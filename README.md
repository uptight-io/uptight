# Uptight

Uptight is a monitoring server. It runs outside checks (HTTP, multi-step HTTP flows with login, TCP, ping, TLS certificate and DNS), turns results into incidents using failure and recovery thresholds, and sends opened, escalated, reminder and resolved alerts to Slack, email, Pushover, ntfy and webhooks. Checks, channels and alert rules live in YAML, in a directory or a git repository. History is stored in plain PostgreSQL 16+ (no extensions).

![The Uptight dashboard: checks grouped by server, problems first, with problems by type and a 24-hour bar per check](site/img/dashboard.png)

Website and docs: [uptight.io](https://uptight.io). Try the read-only [live demo](https://demo.uptight.io).

## Quick start

Try a release with Docker (Linux or macOS, amd64 or arm64):

```sh
mkdir uptight && cd uptight && curl -fsSLO https://uptight.io/compose.yaml
docker compose up -d
docker compose logs uptight | grep setup_url    # open it to make the first admin (valid 1 hour)
```

That runs the published images (`ghcr.io/uptight-io/uptight` and `uptight-web`) with PostgreSQL, pinned by digest to the ones the release signed; to upgrade, download the new compose.yaml the same way and `docker compose up -d`. The first start writes server.yaml, the web UI's settings and every secret into the `etc` volume, and later starts keep them; see the comments at the top of [deploy/release/compose.yaml](deploy/release/compose.yaml) for a LAN trial (`UPTIGHT_PUBLIC_URL`, `UPTIGHT_WEB_BIND`), production with Caddy and Let's Encrypt (`COMPOSE_PROFILES=https`, `UPTIGHT_DOMAIN`), upgrades and backups. For production on Ubuntu or Debian, use the [apt repository](#packages-and-deployment). Then put the agent on each server:

```sh
curl -fsSL https://uptight.io/install-agent.sh | sudo sh -s -- --central https://uptight.example.com --token-file /root/enroll.token
```

See [Agent install](#install). Every download is signed with keys that never touch CI ([Releasing](#releasing)).

From a checkout, for development:

```sh
make up        # builds the image, starts Postgres and Uptight with examples/config
sleep 15
curl -s localhost:8090/healthz                                              # ok
docker compose -f deploy/docker-compose.yaml logs uptight | grep setup_url  # the first admin's one-time link: http://localhost:8091/auth/setup#…
curl -s -H 'Authorization: Bearer dev-token' localhost:8090/api/v1/checks   # JSON array of checks
claude mcp add --transport http uptight-dev http://localhost:8090/mcp --header "Authorization: Bearer dev-mcp-token-0123"   # read-only MCP tools
make down      # stops and removes containers and volumes
```

The stack runs [built-in sign-in](#built-in-sign-in), so `http://localhost:8091` shows a sign-in page. With no admin yet, central logs a one-time setup link for the user `admin` (`setup_url` in its log, valid 1 hour). Open it, choose a password (12 characters or more) and set up two-factor with any authenticator app: admins must have it. Then sign in as `admin`. For another name, or a fresh link: `docker compose -f deploy/docker-compose.yaml exec uptight uptight users setup-link --admin me`.

The compose file mounts `examples/config` (checks, channels and rules), `deploy/server.example.yaml` and `deploy/secrets.example.yaml` (dummy secrets). The example targets are not real, so most checks will report `unknown` or `down`.

The stack is for trying Uptight, not for real use:

- The secret key (`UPTIGHT_AUTH_SECRET_KEY`) and relay token (`UPTIGHT_WEB_TOKEN`) in `deploy/docker-compose.yaml` are fixed, public dev values. Never reuse them; a real install generates its own (the package does, or `sudo uptight auth init`).
- `dev-token` and the MCP token still work in the curl and `claude mcp add` lines above only because the compose server.yaml sets `auth.api_token_access: admin`. Real installs leave it off and use tokens from Settings → Tokens.
- Plain http is fine here only because `public_url` is `http://localhost:8091`. uptight-web reads it, and the sign-in mode, from central's `deploy/server.example.yaml`.
- Central logs a WARN at start that a cluster node is reached over plain http on an address it cannot check is private (`http://uptight:8090`). On compose's own network that is expected.

An optional `agent` profile adds a `uptight-agent` built from this checkout and enrolled with the dev token `dev-enrollment-token`: `docker compose -f deploy/docker-compose.yaml --profile agent up --build -d`, then `curl -s -H 'Authorization: Bearer dev-token' localhost:8090/api/v1/agents`. It sees only its own container (no systemd, almost no processes) and talks to central over plain HTTP (`allow_insecure_http: true`), so it shows enrollment and the `<host>:agent` heartbeat; stop it (`docker compose -f deploy/docker-compose.yaml stop agent`) to see the silent-agent alert, and remove everything with `--profile agent down -v`. The full agent lifecycle (discovery, alerts, silence, buffered results, retire) is covered by `go test ./internal/e2e/`.

`make up-ha` adds the `ha` profile: a second node `uptight-b` on the same database and an nginx load balancer in front of both nodes on `:8088`, and points uptight-web at central through the load balancer (`UPTIGHT_WEB_API_URL=http://lb:8090`). `curl -s -H 'Authorization: Bearer dev-token' localhost:8088/api/v1/cluster` shows which node leads (`uptight-a`, the `uptight` service, normally wins). Stop it with `docker compose -f deploy/docker-compose.yaml stop uptight` and the same curl shows `uptight-b` as leader within 15s (if nginx answers 502 while it marks `uptight` down, run the curl again); uptight-web keeps working through the load balancer. `make down` removes every profile. The default stack also starts uptight-web's public status listener on `:8092` (see [Status pages](#status-pages)). In HA, central's plain-http WARN also names `http://uptight-b:8090`.

Other targets: `make build` (`bin/uptight` and `bin/uptight-agent`), `make build-linux` (amd64 and arm64 binaries of both in `bin/`), `make docker`, `make test`, `make validate-examples`. A systemd unit is in `deploy/uptight.service`.

## Editions and plans

Uptight is open source under the AGPL v3 (`AGPL-3.0-only`). The **Community edition** (this repository) has no limit on hosts or checks. The **Pro build** is a drop-in replacement for the `uptight` binary and the web UI (same config, same database, same agents); a license key turns its features on, by plan:

| Plan | Hosts | Adds |
|---|---|---|
| Community | unlimited | everything in this repository: inventory (servers, disks with fill-time forecasts, Java, packages, containers), discovery, every check type, incidents, alert rules and all channels, one status page, agent upgrades, the MCP server, [users and roles](#users-and-roles) with service accounts and API and MCP tokens, [built-in sign-in](#built-in-sign-in) with local accounts and two-factor; planned: sign-in with your OIDC provider |
| Team | up to 50 | escalation and on-call rotations, the audit log viewer, disk forecast warnings (`forecast_warn_days`), high availability, staged agent upgrade rings, vulnerabilities (with opt-in Fix now), the Prometheus, InfluxDB, SNMP, SSH, Netdata and Glances data sources, unlimited status pages; planned: roles from your identity provider's groups |
| Business | up to 250 | Team's features, plus a commercial license (no AGPL obligations) and priority support; SAML (ask us); planned: SCIM provisioning, team-scoped roles, audit export and access reviews |
| Enterprise | as agreed | Business, for any number of hosts |

- **Hosts** are counted every 10 minutes by the leader: each enrolled agent that is not revoked (silent agents count; retired ones are gone) and each host a data source reports, by host name, each once.
- **Over the limit, nothing stops.** The web UI shows a notice with the count and the limit, and after 30 days a notice that can't be dismissed; monitoring, alerting and every paid feature keep working. The time over the limit survives restarts and failover, and a restart that runs without the license for a while; a license with a different limit starts it afresh. `GET /api/v1/edition` (and `edition` in `GET /api/v1/summary`) returns the edition, plan, licensee, expiry, `max_hosts` and the host count (`hosts`: `hosts`, `max_hosts`, `state` ok, over or grace_ended, `over_since`, `grace_ends`).
- **Audit entries are recorded in every edition**; viewing them (Settings → Audit, `GET /api/v1/audit`, the MCP `audit_log` tool) needs Team. Without it the API answers 403 with `{"error", "needs": "audit_log"}`.
- **Escalation and on-call without Team:** the config still loads, with a warning that the escalations and rotations are accepted but not running. Alert rules still notify their own channels at open, in reminders and at resolve, so no alert is dropped; only escalation steps (including `oncall:` entries) are not sent. See [Escalation and on-call](#escalation-and-on-call).
- **Disk forecast warnings without Team:** the forecasts are shown in every edition; `forecast_warn_days` loads with a warning that it is accepted but not running, and no disk turns warning from a forecast. See [Fill-time forecast](#disk-space).
- **Where the Pro build comes from.** It is published openly, as its own channel next to Community, under the Uptight commercial license (the EULA in each Pro package and image), and does nothing paid without a license key: the `pro` component of apt.uptight.io (`deb [signed-by=…] https://apt.uptight.io stable main pro`; its `uptight` and `uptight-web` are `<version>-0uptight1+pro1`, which apt prefers to Community's `<version>-0uptight1`), the Docker tags `0.13.0-pro`, `0.13-pro` and `latest-pro` (`UPTIGHT_EDITION=-pro` in compose), and tarballs under `https://downloads.uptight.io/pro/<version>/`. Switching keeps data and configuration. Going back takes `pro` out of the source first, or the next `apt upgrade` installs Pro again: `sudo sed -i 's/ stable main pro$/ stable main/' /etc/apt/sources.list.d/uptight.list && sudo apt update && sudo apt install --allow-downgrades uptight=<version>-0uptight1 uptight-web=<version>-0uptight1` (with Docker: remove `UPTIGHT_EDITION` from `.env`, then `docker compose up -d`). The agent is the same for every plan. Community releases and their GitHub releases never contain Pro code. Nix builds are Community only.
- A license is checked at start-up and again every day (a key file that can't be read is tried again every hour). When it expires, paid features keep working for 14 days with a notice giving the date they stop; after that they turn off and a notice that can't be dismissed says so (high availability and vulnerability scanning change at the next restart). A license issued as the earlier `pro` plan keeps Team's features with no host limit.

## Packages and deployment

Releases are published in the apt repository **apt.uptight.io**: one universal package per architecture serves every Ubuntu (18.04 and later) and Debian (12 and later) release. `uptight` and `uptight-agent` are built for amd64 and arm64 (the agent also for armhf), `uptight-web` for all (it needs Node 18.19 or later: Ubuntu 24.04 and Debian 12 ship it, 22.04 needs NodeSource). Package versions are `<VERSION>-0uptight1`, with no distribution suffix.

```sh
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://uptight.io/uptight-archive-keyring.gpg | sudo tee /usr/share/keyrings/uptight-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/uptight-archive-keyring.gpg] https://apt.uptight.io stable main" | sudo tee /etc/apt/sources.list.d/uptight.list
sudo apt update && sudo apt install uptight uptight-web     # central; on a monitored host: uptight-agent
```

Every release package depends on **uptight-archive-keyring**, which installs `/usr/share/keyrings/uptight-archive-keyring.gpg` (replacing the copy fetched above) and is bumped whenever the repository key's expiry is extended or the key changes, so hosts get the new key with their next Uptight upgrade, before the old one stops working. The key's fingerprint is on [uptight.io/docs/downloads](https://uptight.io/docs/downloads.html#keys); `dist/keys/` holds the public keys. Old versions stay in the repository (agent upgrade rings install exact versions).

**Build your own packages** (for your own apt repository): `make clean`, `make uptight`, `make distclean` and `make ubuntu SIGN=no PKGVER=<PKGVER> DISTROVER=<release>`; for the web package `make web`, `make web-test` and `make ubuntu-web SIGN=no PKGVER=<PKGVER> DISTROVER=<release>`. These name their packages `uptight_<VERSION>-0uptight<PKGVER>~<release>_<arch>.deb` and are built for the build host's architecture. Releases are built by `scripts/release/` instead ([Releasing](#releasing)).

The web build needs Node 20.9+ or 22 (npm 10 or later) and HTTPS access to registry.npmjs.org (`npm ci` runs twice). `make ubuntu-web` runs `scripts/check-web-deb.sh` on the package before copying it out, so a package that breaks its invariants is never published. go.mod needs Go 1.27, so `scripts/build.sh` downloads a pinned, checksum-verified Go 1.27.1 into `~/.cache/uptight` on first use. It also runs `go vet` and the unit tests; the database tests need Docker and are skipped with `-short`.

The debian files live in `dist/ubuntu-<release>/debian` and `dist/web-ubuntu-<release>/debian` (keep the copies identical; `go test ./cmd/uptight` checks it, and runs the postinst's server.yaml generation on `dist/templates/server.example.yaml`, so a template edit it no longer matches fails the build) and the packaged config templates in `dist/templates`. Releases build every package from `dist/ubuntu-18.04` and `dist/web-ubuntu-22.04`.

- **uptight** installs `/usr/bin/uptight`, creates the `uptight` system user and installs `uptight.service`. Templates are in `/usr/share/uptight/`: `server.example.yaml`, `secrets.example.yaml`, `env.example`, `starter.yaml` and `examples/config/`.
- **uptight-agent** installs `/usr/bin/uptight-agent` and `uptight-agent.service`. The templates are `/usr/share/uptight-agent/agent.example.yaml` and `agent.env.example`. From 0.8.0 it also ships `/usr/lib/uptight-agent/uptight-agent-upgrade` and the units `uptight-agent-upgrade.service` and `uptight-agent-upgrade.path` (enabled on install, see [Agent upgrades](#agent-upgrades)). From 0.10.0 it also ships `uptight-agent-remediate.service` and `uptight-agent-remediate.path` (enabled on install, inert until agent.yaml sets `remediation.enabled: true`; see [Vulnerability remediation](#vulnerability-remediation-fix-now)). `scripts/check-agent-deb.sh` checks every such package, and `scripts/check-remediate-helper.sh` tests the remediation helper against a real apt in a throwaway Debian or Ubuntu container.

Each package creates its config files on first install, so you only fill in values. It never overwrites a file that exists (a symlink counts, even a broken one), so upgrades keep your edits.

| File | Package | Owner, mode | Created with |
|---|---|---|---|
| `/etc/uptight/server.yaml` | uptight | root:uptight 0640 | a generated `api_token`, one enrollment token and one MCP token named `default`, `mcp.enabled: true`, `public_url: http://localhost:8091`, `secrets_file` set, and at the end an `auth:` block that turns on [built-in sign-in](#built-in-sign-in): `mode: native`, a generated `secret_key` (base64 of 32 random bytes) and a relay token for uptight-web named `web` (`auth.web_tokens`); `database_url` is empty |
| `/etc/uptight/secrets.yaml` | uptight | root:uptight 0640 | comments only |
| `/etc/uptight/env` | uptight | root:uptight 0640 | comments only: optional overrides (`UPTIGHT_DATABASE_URL`, `UPTIGHT_API_TOKEN`, `UPTIGHT_SECRET_*`) that win over server.yaml |
| `/etc/uptight/config/uptight.yaml` | uptight | root:uptight 0640 | a starter config: an http check `uptight-self` of `http://127.0.0.1:8090/healthz` and a commented Slack channel and default rule. Only together with a new server.yaml, and only when `/etc/uptight/config` has no `*.yaml` or `*.yml` file anywhere under it |
| `/etc/uptight/agent.yaml` | uptight-agent | root:root 0600 | placeholder `central_url` and `enrollment_token` to replace |
| `/etc/uptight/agent.env` | uptight-agent | root:root 0600 | comments only: optional `UPTIGHT_ENROLLMENT_TOKEN` and `UPTIGHT_SECRET_*` |
| `/etc/uptight/web.env` | uptight-web | root:uptight-web 0640 | `UPTIGHT_API_URL=http://127.0.0.1:8090` and `UPTIGHT_WEB_TOKEN`, filled in with central's relay token when central is on this host; the optional listener and https settings, commented. How people sign in and `public_url` come from central's server.yaml |

The services are enabled and started on install and restarted on upgrade. Until its file is valid, a service exits with status 78 (EX_CONFIG) and one log line naming the file and the key to set. The units set `RestartPreventExitStatus=78`, so systemd leaves the service stopped instead of restarting it every 5 seconds. Database errors exit 1 and are retried. After an edit, run `systemctl restart <service>`. The postinst prints the next steps when it created server.yaml, agent.yaml or web.env: for server.yaml, `database_url`, where the first admin's setup link is, how to reach uptight-web and the LAN https recipe; for a web.env on a host without central, the two keys to set (`UPTIGHT_API_URL` and `UPTIGHT_WEB_TOKEN`). The uptight-web postinst also says so when web.env has no relay token.

`apt purge` deletes these files, as Debian policy says: `apt purge uptight` deletes server.yaml and secrets.yaml even if you wrote or edited them, `apt purge uptight-agent` deletes agent.yaml and `apt purge uptight-web` deletes web.env and `/var/lib/uptight-web` (its self-signed certificate). It deletes config/uptight.yaml only when it is the starter (its first line is unchanged), so a uptight.yaml you wrote yourself is kept, and `env` and `agent.env` only while every line is still a comment. Back the files up first. `apt remove` keeps them.

First install of central, as root:

```sh
apt install postgresql                  # or use a database on another host
sudo -u postgres createuser -P uptight && sudo -u postgres createdb -O uptight uptight
apt install uptight
#   uptight: set database_url in /etc/uptight/server.yaml, then: systemctl restart uptight
#   uptight: the first admin's one-time setup link (valid 1h) is then in its log: …
#   … (and how to reach uptight-web, below)
editor /etc/uptight/server.yaml          # database_url: postgres://uptight:<password>@localhost:5432/uptight?sslmode=disable
uptight validate --secrets-file /etc/uptight/secrets.yaml /etc/uptight/config
systemctl restart uptight
timeout 60 sh -c 'until curl -sf localhost:8090/healthz; do sleep 1; done'   # ok (migrations run before it listens)
apt install uptight-web                  # needs Node 18.19+ (see Web UI)
journalctl -u uptight -o cat | grep setup_url    # the first admin's link: http://localhost:8091/auth/setup#…
```

A new install signs people in itself ([built-in sign-in](#built-in-sign-in)): local accounts with a password and two-factor, no proxy needed. With no admin yet, central logs a one-time setup link for the user `admin` (a WARN with `setup_url`, also in /var/log/uptight/uptight.log), valid 1 hour. Open it, choose a password and set up two-factor. For another name, or once the link has run out, run `sudo uptight users setup-link --admin <your-name>` (a restart of central also logs a fresh one while there is no admin). The link names `http://localhost:8091`, so open it on that host, or from your own computer through a tunnel: `ssh -L 8091:localhost:8091 <central-host>`, then open the link there. Use `localhost`, not `127.0.0.1`: the address must be exactly `public_url`.

- **Back up `auth.secret_key`** from server.yaml, apart from the database backup: it seals the two-factor secrets ([The secret key](#the-secret-key)). Every HA node needs the same one.
- **The logged link is a credential** until it is used or expires: anyone who can read central's log (root, the `adm` and `systemd-journal` groups, which include Ubuntu's first user, and readers of /var/log/uptight/uptight.log) can set the admin's password with it. If logs leave the host before you have set up the admin, or you prefer the CLI, set `auth.local.bootstrap.enabled: false` ([The first admin and new accounts](#the-first-admin-and-new-accounts)).
- **For the other machines on your LAN:** set `public_url: https://<this host's address>:8091` in server.yaml and `UPTIGHT_WEB_LISTEN=0.0.0.0:8091` in /etc/uptight/web.env, then `systemctl restart uptight uptight-web`. uptight-web serves https itself on that port with a self-signed certificate, and logs its fingerprint for the browser's warning ([Built-in https](#built-in-https)). For [passkeys](#passkeys), name the host (`https://uptight.lan:8091`), not its IP address, and have browsers trust the certificate.
- **Behind your own TLS reverse proxy** (a host name with a real certificate): set `public_url` to its https address, such as `https://uptight.example.com`, keep uptight-web on 127.0.0.1 and restart uptight; uptight-web follows within a minute. See [Reverse proxies](#reverse-proxies).
- **Plain http on a LAN** (last resort): `auth.allow_http: true` in server.yaml's `auth:` block, `public_url: http://192.168.1.10:8091` and `UPTIGHT_WEB_LISTEN=0.0.0.0:8091`. Passwords and session cookies then cross the network unencrypted, and admins see a banner saying so.
- **The api_token no longer opens `/api/`** on a new install (`auth.api_token_access` is off in native mode). For scripts, make a token on Settings → Tokens or with `sudo uptight tokens create`.
- **A sign-in proxy (SSO) instead:** set `mode: header` in the `auth:` block the package wrote (edit that block; a second `auth:` key is a YAML error) and restart uptight; uptight-web follows. See [Use a sign-in proxy instead](#use-a-sign-in-proxy-instead).

To get Slack alerts, create an incoming webhook in Slack, add it to `/etc/uptight/secrets.yaml` as one line, `slack_alerts_url: https://hooks.slack.com/services/...`, and uncomment the channel and rule in `/etc/uptight/config/uptight.yaml`. More samples are in `/usr/share/uptight/examples/config/`; or use `config.git` in server.yaml. The generated enrollment token for agents is `agents.enrollment_tokens` in server.yaml.

**Ports.** From 0.3.2 the defaults are **8090** for central (`listen` in server.yaml: the API and agent pushes) and **8091** for uptight-web (`UPTIGHT_WEB_LISTEN`). Upgrades keep the ports you have: the packaged server.yaml and web.env set them explicitly, and an upgrade never rewrites those files. Only a server.yaml with no `listen` key moves from 8080 to 8090. To change ports on an existing install, set `listen` in server.yaml, and `UPTIGHT_API_URL` and `UPTIGHT_WEB_LISTEN` in web.env to match, then restart uptight and uptight-web. Agents' `central_url` and any proxy in front need the new port too.

Moving a host from the manual install (`/usr/local/bin`, a unit in `/etc/systemd/system`) to the packages: a unit file in `/etc/systemd/system` overrides the packaged one, so remove it. Run `systemctl disable uptight-agent`, then `rm /etc/systemd/system/uptight-agent.service /usr/local/bin/uptight-agent`, then `systemctl daemon-reload && systemctl enable --now uptight-agent`. Do the same for `uptight` on central. The Ansible play does this for agents.

The repository has amd64 and arm64 packages of every program (and armhf for the agent). On other architectures, use the agent binary from downloads.uptight.io.


### Logs

Both programs write JSON lines to stdout (the journal: `journalctl -u uptight`, `journalctl -u uptight-agent`). With `-log-file`, which the packaged units set, they also append to `/var/log/uptight/uptight.log` and `/var/log/uptight-agent/uptight-agent.log`. logrotate rotates these daily and keeps 14 (copytruncate). If the log file can't be opened, the program logs to stdout only and says so; it does not refuse to start.

When an agent can't reach central (network, DNS, TLS, proxy or central down), it logs the following on its own host:
- one WARN when the outage starts, `cannot reach central; results are buffered on disk until it is back`, with the error, `central_url` and buffer limits;
- `central still unreachable; results stay buffered` at most once a minute while the error is unchanged, and at once when it changes, with `down_for`, `failed_pushes` and `buffered`;
- one INFO on recovery, `connection to central restored; sending buffered results`, with `down_for`;
- a WARN, `result buffer limit reached; dropped the oldest unsent results`, if the outage outlasts the buffer (24h or 50 MiB).

Central sees the same outage as the `<host>:agent` heartbeat check going down ("agent silent"), which alerts through the normal rules.

### Upgrading to 0.14

- **Disk fill-time forecasts.** Central estimates when each disk reaches its critical threshold and 100% from the hourly peaks it already keeps, and shows it as `full in about 3 days` on Inventory → Disks (a **Forecast** column, sortable), the disk check's page and the dashboard's Detail column ([Fill-time forecast](#disk-space)). It collects and stores nothing new and needs no agent upgrade; disks that have been reporting for a day get a forecast within a minute of central starting.
- **Optional forecast warning (Team).** `forecast_warn_days` in `defaults`, `defaults.by_type.disk` or `defaults.overrides` turns an up disk into a warning when the forecast says critical is that many days away or less. It is unset (off) by default, and needs every central node on 0.14: an older node rejects the key.
- **API and MCP.** `GET /api/v1/inventory/disks` rows have `forecast` and accept `sort=fill`; `GET /api/v1/checks/{name}` has `disk_forecast`; dashboard and server rows of a filling disk have `disk_forecast` (the summary). An older uptight-web ignores them. No migration.
- **Daily digest.** Migration `00021` adds `daily_digests` and a nullable `digest_id` column on `outbox`. Commit `daily_digest:` only after every central node runs this version (older nodes reject the key).
- **Service alert grouping.** Migration `00022` extends `alert_groups` for `kind = 'service'`. Upgrade every central node before setting `group_alerts: true` on a service (older nodes reject the key).
- **Quiet grouped resolves.** Migration `00023` adds `quiet_resolves`, nullable `quiet_resolve_id` columns on `incidents` and `outbox`, and updates `outbox_one_owner` (`NOT VALID`) with a 5s lock timeout. Upgrade every central node so failovers handle resolve summaries consistently; rolling back to an older node requires running down to migration 22 (`outbox` rows with `quiet_resolve_id IS NOT NULL` are rejected by older binaries).

### Upgrading to 0.13

0.13 puts every sign-in setting in central's server.yaml. uptight-web asks central how people sign in, and can serve https itself, so a LAN install needs no reverse proxy.

- **uptight-web follows central.** It reads `auth.mode`, `public_url` and the sign-in proxy's settings from central (`GET /api/v1/auth/config`) at start and every minute, and switches without a restart. web.env needs only `UPTIGHT_API_URL` and `UPTIGHT_WEB_TOKEN`. While central does not answer, uptight-web shows a "starting" page (503) and keeps retrying, instead of exiting.
- **⚠ A relay token is required.** uptight-web no longer starts with the api_token: `UPTIGHT_API_TOKEN` without `UPTIGHT_WEB_TOKEN` exits 78. Run `sudo uptight auth init` on central before you upgrade uptight-web: it adds a relay token to server.yaml and fills web.env on the same host. On another host, copy the token into `UPTIGHT_WEB_TOKEN` yourself. Header mode needs one too; central warns at start when it has none.
- **⚠ A server.yaml without `auth.mode` now means native** (built-in sign-in), and central exits 78 unless it has `public_url`, `auth.secret_key` and a relay token; the message lists every missing item. An install behind a sign-in proxy that relied on the old header default must say so first: add `mode: header` to its `auth:` block (or a block `auth:` / `  mode: header`). Packages since 0.12.1, the Docker quick start and the NixOS modules already write a mode. Upgrades never change server.yaml.
- **Moved from web.env to server.yaml:**

  | web.env (no longer read) | server.yaml |
  |---|---|
  | `UPTIGHT_WEB_AUTH` | `auth.mode` |
  | `UPTIGHT_WEB_PUBLIC_URL` | `public_url` |
  | `UPTIGHT_WEB_ALLOW_HTTP` (also in central's /etc/uptight/env) | `auth.allow_http` |
  | `UPTIGHT_WEB_IDENTITY_HEADER` | `auth.header.identity_header` |
  | `UPTIGHT_WEB_GROUPS_HEADER` | `auth.header.groups_header` |
  | `UPTIGHT_WEB_DEFAULT_USER` | `auth.header.default_user` |
  | `UPTIGHT_WEB_PROXY_ADDRS` | `auth.header.proxy_addrs` |

  uptight-web logs one WARN for each old variable it finds and ignores it, except `UPTIGHT_WEB_PROXY_ADDRS`: it limited who may reach uptight-web, so uptight-web exits 78 until you move it. `UPTIGHT_WEB_AUTH=native` is still read, as a check: against a central in header mode uptight-web stays on its starting page and logs an ERROR. Central warns when `UPTIGHT_WEB_ALLOW_HTTP` is still set in its environment.
- **The first admin's setup link is logged.** In native mode with local accounts and no usable admin, the leader creates (or reuses) the user `admin` and logs a one-time setup link at WARN (`setup_url`, valid 1 hour). A link from the log stops working once another admin can sign in. `auth.local.bootstrap.enabled: false` turns this off; `auth.local.bootstrap.username` picks another name.
- **Built-in https.** uptight-web serves https on its own port when central is native, `public_url` is https and uptight-web listens on an address other machines reach, with a self-signed certificate in `/var/lib/uptight-web` ([Built-in https](#built-in-https)). The units now have `StateDirectory=uptight-web`. A uptight-web on loopback, as packaged installs have it, is unchanged. A reverse proxy that speaks plain http to a uptight-web on a non-loopback address must now send `X-Forwarded-Proto: https`, or set `UPTIGHT_WEB_TLS=off` ([Reverse proxies](#reverse-proxies)).
- **Header mode checks Origin** on form posts whenever `public_url` is set, since uptight-web now has it in every mode: set it to the address people open.
- **`public_url` is checked strictly, in every mode:** a scheme of http or https, no user, query, fragment or path other than `/`, no trailing dot, `%` or IPv4-mapped IPv6 address in the host, a non-ASCII host written in punycode, and a port without leading zeros.
- **Packages.** A new web.env has the two keys. The uptight-web postinst only fills an empty `UPTIGHT_WEB_TOKEN` with central's relay token; it no longer writes `UPTIGHT_WEB_AUTH`, never fills `UPTIGHT_API_TOKEN`, and says so when web.env has no relay token. `apt purge uptight-web` also removes `/var/lib/uptight-web`.
- **Docker.** The compose `web` service drops `UPTIGHT_WEB_AUTH` and `UPTIGHT_WEB_PUBLIC_URL` and keeps its state in the `web-state` volume; `web-ha` is gone (`make up-ha` points `web` at the load balancer). The image has `/var/lib/uptight-web` and `UPTIGHT_WEB_STATE_DIR`.
- **NixOS.** `services.uptight-web.auth`, `publicUrl`, `allowHttp`, `apiTokenFile`, `identityHeader` and `defaultUser`, and `services.uptight.allowHttp`, are removed; evaluation names the replacement in `services.uptight.settings` (`auth.mode`, `public_url`, `auth.allow_http`, `auth.header.*`). New: `services.uptight-web.tls`, `tlsCertFile` and `tlsKeyFile`. The hub's `public_url` defaults to `http://localhost:<port>` only while uptight-web on the same host listens on loopback; with uptight-web on the same host the hub also generates the relay token in header mode.
- **Passkeys.** People can add passkeys on Your account and sign in with one; a passkey satisfies `auth.local.require_totp`. They need `public_url` on https (or `http://localhost`) with a host name, not an IP address; central logs why when they are off. `auth.local.passkeys: false` turns them off. See [Built-in sign-in](#built-in-sign-in).
- **Order.** Upgrade central first. A new uptight-web against an older central stays on its starting page and logs that central is too old.
- **Migrations.** 00019_passkeys adds the `user_passkeys` table and `sessions.passkey_id` (new objects only; no rewrite of existing tables).

### Upgrading to 0.12.1

> Going from 0.12.0 or earlier straight to 0.13? Read [Upgrading to 0.13](#upgrading-to-013) instead of the uptight-web parts below: uptight-web no longer has a mode of its own, and its package no longer adds `UPTIGHT_WEB_AUTH=header`.

0.12.1 makes [built-in sign-in](#built-in-sign-in) the default for new installs: the packages, the Docker quick start and the NixOS modules now set up local accounts with two-factor, so a new uptight-web is never open to everyone.

- **Existing config files are never changed.** An upgrade keeps your server.yaml and web.env as they are. Central's own default is unchanged too: a server.yaml without `auth.mode` still runs in header mode.
- **uptight-web's default changes. A web.env without `UPTIGHT_WEB_AUTH` now means `native`** (an empty `UPTIGHT_WEB_AUTH=` counts as unset).
  - **Package installs keep header mode on their own.** Upgrading the uptight-web package from 0.12.0 or earlier appends `UPTIGHT_WEB_AUTH=header`, with a comment, to a /etc/uptight/web.env that names no mode or sets it empty, and says so. Your proxy setup keeps working; nothing to do. Later upgrades never add the line again, and a symlinked web.env is left alone.
  - **Everything else must add it by hand:** uptight-web run from Docker, Compose, a tarball or any environment you set yourself, behind a sign-in proxy (header mode) or with no sign-in, needs `UPTIGHT_WEB_AUTH=header`, then a restart. Without it uptight-web 0.12.1 starts in native mode, exits 78 and stays stopped; its log line ends with `UPTIGHT_WEB_AUTH is not set, and native is the default; set UPTIGHT_WEB_AUTH=header if a sign-in proxy signs people in`.
  - Installs already on built-in sign-in have `UPTIGHT_WEB_AUTH=native` and need nothing. To move a header install to built-in sign-in later, see [Switch an install that runs a proxy](#switch-an-install-that-runs-a-proxy).
- **`UPTIGHT_WEB_DEMO=1`** without `UPTIGHT_WEB_AUTH` still means header mode, so a read-only demo keeps working.
- **New package installs** write `auth.mode: native`, a generated `auth.secret_key`, the relay token and `public_url: http://localhost:8091` into server.yaml, and `UPTIGHT_WEB_AUTH=native` and `UPTIGHT_WEB_PUBLIC_URL=http://localhost:8091` into web.env ([Packages and deployment](#packages-and-deployment)). The postinst prints the next steps, including the first admin: `sudo uptight users setup-link --admin <your-name>`.
- **Plain-http banner.** With `UPTIGHT_WEB_ALLOW_HTTP=1` on a LAN address, people who can manage users see a warning on the dashboard and Settings that passwords and session cookies cross the network unencrypted.
- **Plain http on loopback** is now allowed on the same hosts in central and uptight-web without `UPTIGHT_WEB_ALLOW_HTTP`: `localhost`, any `*.localhost` name (in any case), a 127.x.x.x address written as a full dotted quad, `[::1]`, and an IPv4-mapped 127 address (`[::ffff:127.0.0.1]`). Both now accept `1`, `true`, `yes` or `on` (any case) for `UPTIGHT_WEB_ALLOW_HTTP`.
- **New uptight-web next to an existing central.** When the uptight-web package creates web.env on a host whose server.yaml is not in native mode, it writes `UPTIGHT_WEB_AUTH=header`, so it matches central, and prints how to switch both to built-in sign-in. Next to a native central it stays native, even when it cannot read a literal relay token; then set `UPTIGHT_WEB_TOKEN` yourself.
- **NixOS:** `services.uptight-web.auth` now defaults to `"native"`, and the hub follows it. A proxy setup must set `services.uptight-web.auth = "header"` (and `services.uptight.settings.auth.mode = "header"` on a hub without uptight-web). See [Central and web on one host](#central-and-web-on-one-host).
- **New look, nothing to do.** The web UI's accent and logo are now blue (green means up only), waiting items are violet, and the header has a **System / Light / Dark** theme toggle ([Theme](#pages)). System, the default, behaves as before.
- **Migrations.** None.

### Upgrading to 0.12

0.12.0 adds [built-in sign-in](#built-in-sign-in): local accounts with a password and two-factor (TOTP), so uptight-web no longer needs a sign-in proxy in front. Central runs the sign-in and keeps the sessions; uptight-web shows the pages. It is free in every edition. Sign-in with your OIDC provider comes in the next release.

- **Nothing changes on upgrade.** In 0.12.0 header mode stays the default (0.12.1 changes that for new installs, above). Central and uptight-web work as in 0.11 until you set `auth.mode: native` in server.yaml.
- **Upgrade every central node and uptight-web to 0.12 before you switch.** uptight-web 0.12 with `UPTIGHT_WEB_AUTH=native` exits 78 while central is older or still in header mode, and uptight-web 0.11 exits 78 with `native`.
- **To switch,** on central:

  ```sh
  sudo uptight auth init                      # secret key + relay token, fills UPTIGHT_WEB_TOKEN in web.env
  sudo uptight users setup-link --admin you   # prints https://…/auth/setup#…
  # server.yaml:  auth: { mode: native, … }   ; public_url: https://uptight.example.com
  # /etc/uptight/web.env: UPTIGHT_WEB_AUTH=native, UPTIGHT_WEB_PUBLIC_URL=https://uptight.example.com
  systemctl restart uptight uptight-web
  ```

  Then open the link within the hour, choose a password and set up two-factor. In a cluster, give every node the same `auth:` block. Details, and what https needs, are in [Switch an install that runs a proxy](#switch-an-install-that-runs-a-proxy).
- **The api_token stops opening `/api/` in native mode** (`auth.api_token_access: off`). Move scripts to a service account's token first, or set `auth.api_token_access: admin`.
- **People your proxy named cannot sign in in native mode.** Header users have no password; give each person a local account. Their old user and its audit history stay.
- **NixOS:** `services.uptight-web.auth = "native"` and `services.uptight.authSecretKeyFile`, with `settings.auth.mode = "native"`. From 0.12.1 native is the modules' default and the key is generated ([Central and web on one host](#central-and-web-on-one-host)).
- **Migrations.** None: the tables for sign-in came with 0.11.
- **ntfy channel** (free in every edition): alerts to an [ntfy](https://ntfy.sh) topic, on ntfy.sh or your own server, with priority by severity and a tap that opens the incident. Nothing to do on upgrade; see [ntfy](#ntfy).

### Upgrading to 0.11

0.11.0 adds [users and roles](#users-and-roles). Central now records everyone your sign-in proxy names as a user, checks every API call against that user's role (`none`, `viewer`, `responder`, `editor` or `admin`), and has API and MCP tokens with a role and an expiry, for people and for service accounts. It is free in every edition. Sign-in itself does not change: 0.11 keeps your proxy, and built-in sign-in comes in a later release.

- **Nothing changes on upgrade.** Without an `auth:` block in server.yaml, central runs in header mode. Every name the proxy sends becomes a user with the role `admin`, so everyone keeps the rights they had. Lower roles in Settings → Users, or set `auth.header.default_role`.
- **Upgrade central first, then uptight-web.** uptight-web 0.11 asks central who the user is on every page, to hide the buttons their role cannot use. An older central does not know the question, and uptight-web then shows every button, as before. uptight-web 0.10 keeps working in front of central 0.11.
- **Upgrade every node before you add `auth:`.** An older central refuses a server.yaml with an `auth:` block. A new package install writes one, so install 0.11 on every node of a cluster first.
- **Give uptight-web its own token (optional).** Run `sudo uptight auth init` on central, then `systemctl restart uptight` and `systemctl restart uptight-web`. It adds a relay token to server.yaml and puts it in web.env in place of the api_token, so uptight-web and its public status listener no longer hold a credential with admin rights. See [uptight-web's relay token](#uptight-webs-relay-token). In a cluster, copy the same `auth:` block to every node.
- **Scripts that send `X-Forwarded-User` with the api_token** now act as that user. Central creates the user on first use with `auth.header.default_role`, and a lower role takes those rights away from the script. For scripts and CI, use a service account's token: `sudo uptight tokens create --service ci --role responder`.
- **The everyone-is-admin warning.** Without a sign-in proxy, everyone who reaches uptight-web acts as the admin user `web`. uptight-web now logs a warning at start when neither `UPTIGHT_WEB_PUBLIC_URL` nor `UPTIGHT_WEB_PROXY_ADDRS` is set, and admins see a banner. See [Users and roles](#without-a-sign-in-proxy-everyone-is-admin).
- **Secrets need an admin.** Adding a `${secret:…}` reference to a check or channel, or sending one to a new host, needs the admin role ([Secrets and editors](#secrets-and-editors)). Everyone is an admin until you lower roles, so this changes nothing at first.
- **MCP.** The new `mcp.enabled: true` serves `/mcp` for MCP tokens made in Settings → Tokens, even with no `mcp.tokens`. Without the key, `/mcp` works as before.
- **New package installs** get a relay token named `web` (`auth.web_tokens`) and `mcp.enabled: true` in server.yaml, and the packages fill `UPTIGHT_WEB_TOKEN` in web.env instead of `UPTIGHT_API_TOKEN`. An existing server.yaml or web.env is never changed.
- **Migrations.** 0.11.0 runs two. 00017 adds the tables for users, sessions and tokens, and two columns to the audit log. It only changes the catalog, so it is quick. 00018 builds an index on the audit log without blocking writes, so on a large audit log it can take a while. If the build is interrupted, the next start builds it again; you do not need to drop anything by hand. In a cluster the nodes take a lock, so one node runs the migrations and the others wait.

### Upgrading to 0.10

0.10.0 adds [Docker containers](#containers): on Linux the agent finds the host's Docker containers, and each compose service or long-running container becomes a check that alerts when it exits, turns unhealthy, crash-loops or is killed for running out of memory, and `<host>:docker-daemon` alerts when the Docker daemon dies. Containers are free in every edition.

0.10.0 also ships [signed self-update](#signed-self-update) for agents that are not deb installs (agents before 0.10.0 that are not deb installs show `manual: not installed from the deb` in Fleet: replace them by hand once), [vulnerability remediation](#vulnerability-remediation-fix-now) (Fix now, off by default), the Team and Business [plans](#editions-and-plans) with their host limits, and the Packages inventory ([Pages](#pages)). Their upgrade notes are in those sections; the notes below cover containers and the changes shared by the whole release.

- **Upgrade central first, then uptight-web, then agents.**
  - An older central drops the container items a 0.10.0 agent sends. The agent logs once `central does not accept containers yet; upgrade central to watch this host's containers`.
  - uptight-web shows the **Containers** tab only when central lists `containers` in `capabilities` of `GET /api/v1/cluster` (asked at most once a minute). A new uptight-web in front of an older central keeps the tab hidden; it appears within a minute of central's upgrade.
  - Central assigns container checks only to agents 0.10.0 and later. An older agent sends no container items, so nothing changes for it. If the config would give it a container check anyway (an `agent_checks` entry of kind `container`), central leaves it out and logs once `agent too old for some kinds`, and the server page, Inventory → Containers and `needs_agent` in the API say it needs 0.10.0.
- **Migrations.** The containers feature adds none. 0.10.0 runs migrations 00014 (the `remediations` and `agent_remediation` tables), 00015 (the `plan_usage` table) and 00016 (the `agent_package_items` table and the `agent_packages.items_hash` column) when the new `uptight` starts. They add tables and one defaulted column, rewrite nothing and are quick.
- **Hosts with Docker start alerting.** An agent upgraded to 0.10.0 on a host with Docker watches every container whose restart policy is `always` or `unless-stopped`, and the Docker daemon itself, with severity `critical`. If you do not want that, commit two discovery rules first (`{ name: no-containers, action: ignore, kind: container }` and `{ name: no-docker-daemon, action: ignore, kind: container-runtime }`), or set `containers: { enabled: false }` in that host's agent.yaml. Older agents reject the `containers` key: add it only after the host runs 0.10.0.
- **docker.service and containerd.service** default to ignored on a host whose `<host>:docker-daemon` is watched ("covered by `<host>:docker-daemon`"). A unit you watched by a decision or a rule stays watched.
- **Commit `kind: container`, `kind: container-runtime` and `image:` rules only after every central node and the `uptight` binary your CI uses for `uptight validate` run 0.10.0.** Older ones reject them.
- **Alert text.** Slack alerts now escape `<`, `>` and `&` in every title and message, so text from a monitored system cannot @-mention a channel or disguise a link. Pushover alerts (plain text, as before) and webhook payloads are unchanged; see [Alert rules](#alert-rules).
- **Central keeps more in memory.** The latest detail of a container check (replicas, image, health output, restarts) is kept in the leader's memory only: after a restart or a failover it is blank until the check's next result. Discovery decisions are cached too: a decision written straight into the database, not through the API or UI, takes effect at the next config apply, decision change or restart. A default-watched container that disappears is retired an hour later; that hour starts again after a restart or failover, so it is retired a little later, never earlier.
- **Agent check rows** (`checks.updated_at` of checks owned by an agent) now change only when a check's type, env, severity or spec changes, not on every inventory push.
- **Building:** `make` refuses to build a `VERSION` older than a kind's minimum agent release (0.10.0 for containers).

### Upgrading to 0.9.2

0.9.2 adds a [**Refresh feeds now**](#refresh-feeds-now) button on the Security page and `POST /api/v1/vulnerability-feeds/refresh`, so a big CVE does not have to wait for the next scheduled feed refresh.

- **Central and uptight-web only.** No agent change; agents stay on any 0.9.x.
- **No migration.** The database stays at 00013. Who refreshed last is read from the audit log.
- **Upgrade central before uptight-web.** A 0.9.2 uptight-web in front of an older central shows the button, but clicking it only flashes `upgrade central to 0.9.2 to refresh feeds`.
- **Consider `vulnerabilities.refresh: 1h`** in server.yaml (see [Feeds](#feeds-and-why-these)). It is cheap, and the button then matters less.
- A feed is now shown stale only after 3 x max(`refresh`, 24h) without new data, so a 1h refresh does not mark a feed whose upstream has not changed for a few hours as stale. With the 24h default nothing changes.

### Upgrading to 0.9.1

0.9.1 adds [intermittent-failure warnings](#intermittent-failures): a check that keeps failing some of its runs without ever reaching `fail_threshold` in a row opens one INTERMITTENT warning incident. It is on by default for `http-flow` checks only.

- **No migration.** The database stays at 00013.
- **http-flow checks that already fail intermittently open INTERMITTENT warnings right after the upgrade.** Review them, or opt out with `defaults.by_type.http-flow.intermittent: {enabled: false}`.
- **Commit `intermittent` keys only after every central node and the `uptight` binary your CI uses for `uptight validate` run 0.9.1.** Older ones reject the key. The built-in http-flow default needs no config.
- **The same applies to checks created or edited in the web UI:** do not add `intermittent` to a UI check until every central runs 0.9.1. A 0.9.0 node rejects the whole config revision while one UI object has it.
- **run_from up results now store their location** (a few bytes of detail per row) so a new leader can rebuild each location's window. The results API is unchanged.
- **Upgrade central before uptight-web.** An older uptight-web shows the warning status without the banner or the INTERMITTENT badge.
- **Keep a mixed 0.9.0/0.9.1 cluster short.** A 0.9.0 leader never opens INTERMITTENT incidents and does not count runs. It resolves an open one on any confirmed change to up (for example a never-confirmed check confirming up after `recovery_threshold` runs, or a confirmed warning recovering) without waiting for `of` clean runs, with a plain resolved notification (no `intermittent: true`). While it leads, a confirmed warning or a no-data condition on a check with an open INTERMITTENT incident raises nothing new. (A confirmed down still escalates it.)
- **Rolling back,** in this order:
  1. on 0.9.1, commit `defaults.by_type.http-flow.intermittent: {enabled: false}`, and `enabled: false` on every by_type, override or check that opted in;
  2. still on 0.9.1, remove `intermittent` from every UI-owned check in Config > Checks (the MCP `list_config` tool with `kind=checks` lists every check with its owner and spec; MCP is read-only, so edit in the UI). The by_type disables from step 1 keep detection off for these checks;
  3. wait until `GET /api/v1/incidents?state=open` lists no `kind: intermittent`;
  4. stop every 0.9.1 central;
  5. commit the removal of every `intermittent` key from the config repository;
  6. start 0.9.0.

  Removing the git keys while 0.9.1 still runs turns detection back on and reopens the incidents. If 0.9.0 does not start with `no valid config: … ui: check "<name>": …` because a UI check still has the key, start a 0.9.1 central again and remove it there, or retire that check with the SQL in [Recovery: central will not start because of a UI object](#recovery-central-will-not-start-because-of-a-ui-object).

### Upgrading to 0.9

0.9.0 adds [vulnerability detection](#vulnerabilities): agents report their installed OS packages, central matches them daily against Canonical's Ubuntu security data, NVD, CISA KEV and EPSS, and uptight-web gets a **Security** tab with CVE alerts and Accept.

- **⚠ Migration 00013** runs automatically when the new `uptight` starts. It adds new tables (`agent_packages`, the `vuln_*` feed, match, accept and alert tables) and one defaulted column on `agents` (`packages_hash`, catalog-only). It rewrites nothing and is quick.
- **Upgrade central and uptight-web to 0.9.0 first, then agents.** Only uptight-agent 0.9.0 reports packages; older agents count as `no data` under Servers scanned on the Security page. An older central ignores what a 0.9.0 agent sends, and a 0.9.0 agent that meets a 0.8 central (10 MiB body limit) drops its package list and retries, then sends it again within 6 hours of central's upgrade.
- **`vulnerabilities:` in server.yaml is optional**: scanning is on by default with the official feeds. Add the key to a node's server.yaml only after that node runs 0.9.0: an older central refuses to start with an unknown key.
- **Alerts stay off until you commit `vulnerability_alerts`.** The first scan of a fleet can list many actionable CVEs at once. Review the Security page, accept what you tolerate, then commit `vulnerability_alerts: {}` (or `enabled: true`), and only after every central node **and the `uptight` binary your CI uses for `uptight validate`** run 0.9.0 (older ones reject the key). Committing `enabled: false` is the same as leaving it out.
- **Allow the egress hosts** (central leader only): `osv-vulnerabilities.storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com`, and `nvd.nist.gov` when you run NixOS servers. See [Vulnerabilities](#vulnerabilities) for the proxy settings and the first download's size.
- **A proxy in front of `/agent/v1/`** should allow 14 MiB request bodies (see [Behind a proxy](#behind-a-proxy-and-autoscaling)).
- **New logo:** uptight-web shows the Uptight mark in the header and as the browser tab icon (`/static/favicon.svg`; `/favicon.ico` redirects to it). Nothing to configure.
- **Rolling back:** remove `vulnerability_alerts` from the config repository and `vulnerabilities:` from server.yaml first; then roll the database back to 12 only with the migration tool used for earlier upgrades (the down migration drops the new tables and the column).

### Upgrading to 0.8

0.8.0 adds [agent upgrades](#agent-upgrades) controlled by central: rings in the config repository decide when each uptight-agent installs a newer version, and Fleet shows where every server stands.

- **⚠ Migration 00012** runs automatically when the new `uptight` starts. It adds three columns to `agents` (`version_since`, `upgrade`, `upgrade_requested`): catalog-only, no table rewrite; the lock is waited for at most 5s.
- **Agents need 0.8.0 installed once by hand** (apt or the Ansible play). After that they keep themselves current. Older agents show `manual: install 0.8.0 once by hand`.
- **`auto_upgrade` in agent.yaml needs uptight-agent 0.8.0**: an older agent refuses to start with it (strict config, exit 78, and systemd does not restart it). Add it only after the agent runs 0.8.0 (until then keep servers out with `paused` or `on:` of their ring), and remove it before downgrading an agent below 0.8.0.
- **Central and uptight-web 0.8.0** drive and show it. uptight-web 0.8.0 on an older central shows no badges and no Rollouts panel.
- **Commit `agent_upgrades` only once every central node runs 0.8.0**: an older node rejects that revision (strict config decoding), as does an older `uptight validate` in CI.
- **pm2 and systemd crash loops** (agent-only): a pm2 app or systemd unit that keeps restarting now raises a warning, and from 6 restarting runs in 10 minutes it goes down (see Restarts and crash loops under [Auto-watch and approval](#auto-watch-and-approval)). Agents report it once they run 0.8.0; nothing to configure.
- **Rolling back:** remove `agent_upgrades` first; then roll the database back to 11 only with the migration tool used for earlier upgrades (the down migration drops the three columns).

### Upgrading to 0.7

0.7.0 adds [deploy windows](#deploy-windows-jenkins): maintenance windows opened through the API by a deploy job, with scoped tokens and announcements. Upgrade **central (the hub) and uptight-web**; **agents are unaffected** and need no upgrade.

- **⚠ Migration 00011** runs automatically when the new `uptight` starts. It adds the table `maintenance_windows`, the column `outbox.maintenance_window_id` with a `NOT VALID` foreign key, swaps the `outbox_one_owner` constraint (also `NOT VALID`) and adds a partial index on `outbox`. The constraints do not scan the outbox, but the index reads it once (about a second per million rows) while the lock is held, and notifications wait for it; `SELECT count(*) FROM outbox;` estimates the pause. Each lock is waited for at most 5s; a node that times out exits and is restarted.
- Upgrade central first, then uptight-web: a 0.7 uptight-web on a 0.6 hub says `central does not support deploy windows yet (needs 0.7.0)` when a window is started.
- **Upgrade every central node together** (stop all, upgrade, start), as for 0.5; at the least, open no deploy window until every node runs 0.7.0. A mixed 0.6/0.7 cluster is unsupported: a 0.6 node that leads after migration 00011 ignores deploy windows (their held alerts fire), never expires them, and sends their announcements without Slack escaping or the Pushover low priority.
- New keys: `maintenance.tokens` in server.yaml (and `UPTIGHT_MAINTENANCE_TOKEN`), and `maintenance_announce` in the config repository. Both are optional. Webhook receivers may now get `"event":"maintenance"` with `"incident_id":0` and empty check fields; the details are in the `"maintenance"` object.
- **Rolling back:**
  - First end every active deploy window (**End now**, or `DELETE`) and wait until `GET /api/v1/maintenance` shows none active and Settings shows no pending deliveries.
  - Remove `maintenance:` from server.yaml (an older central refuses to start with it, since server.yaml is decoded strictly).
  - Remove `maintenance_announce` from the config repository (an older central rejects the revision).
  - Roll the database back to 10 only with the migration tool used for earlier upgrades. Its down migration deletes the window announcements still in the outbox.

**0.7.1** makes disk, cpu, memory and io checks read **CRITICAL** instead of DOWN. Upgrade **central (the hub) and uptight-web only**; agents are unaffected and there is no migration.

- Alerts read `CRITICAL: app-01:disk:var [prod/critical]`, `STILL CRITICAL (12m): …`, `WARNING → CRITICAL: …` and `STORM: 12 disk checks CRITICAL in dc=east`; other check types keep `DOWN (was WARNING): …`. The web UI shows a `Critical` badge, `critical` in history, and group headers such as `1 of 5 critical, 1 of 5 down`.
- The status is still `down`, so `alert_rules` `level: [down]`, escalation `levels`, `fail_threshold`, history, uptime, status filters (`status=down`) and status pages are unchanged. Mail filters or Slack keyword alerts that match `DOWN:` should also match `CRITICAL:`.
- Webhook payloads keep `"level":"down"` and add `"level_label":"critical"` (also on each `group.members[]`; maintenance and channel-test payloads carry a `level_label` equal to their `level`). The API adds `status_label` (checks, dashboard rows, results), `level_label` (incidents, incident timeline entries, history incidents, plus `peak_level_label`), the group `status_label` and `counts.critical`; `status=critical` is rejected with a hint to use `status=down`.
- Upgrade in either order: an older uptight-web shows Down until it is upgraded, and a 0.7.1 uptight-web on a 0.7.0 hub derives Critical from the check type for check, Run now, incident and history badges; group headers keep `Down` and `1 of 3 down` until the hub is upgraded, since they need `counts.critical`. Central nodes can be upgraded one at a time: until every node runs 0.7.1, alerts sent while a 0.7.0 node leads still read DOWN and webhooks carry no `level_label`, so receivers should treat `level_label` as optional and fall back to `level`. Incidents already open switch to the new wording at their next reminder, escalation or resolve. Rolling back needs no database step.

**0.7.4** makes agents report the server's IP address as [host facts](#agent-facts): `ip`, `ips`, and on EC2 `ec2.local_ipv4` and `ec2.public_ipv4`. No migration and no new endpoint; rolling back needs no database step.

- **Agents must be 0.7.4** to report them. uptight-web 0.7.4 shows the Fleet IP column (with any central). **Central 0.7.4** is needed for the group-header ip and to rank them as facts.
- **Upgrade central first.** On an older central a 0.7.4 agent's `ip`/`ips` rank as agent.yaml tags (above token tags and tag rules), `ec2.*` as AWS tags, and an older uptight-web shows them as badges in the Tags column.
- Tag rules that match `ip`/`ips` only work on central 0.7.4+. On an older central, or after a rollback, they stop matching and checks scoped by the tags they set are retired (closing their incidents).
- uptight-web 0.7.4 shows any tag named `ip`, `ips`, `ec2.local_ipv4` or `ec2.public_ipv4` in the IP column (and the group header) instead of as a Tags badge, whatever the agent version.
- Rename agent.yaml tags named `ip` or `ips` before upgrading an agent, or set them with a tag rule instead.

### Upgrading to 0.6

0.6.0 adds [CPU, memory and IO](#cpu-memory-and-io) checks. It has **no database migration**: host results reuse the result history columns disk results already use.

- Upgrade central and uptight-web first. An older central logs `invalid kind "cpu"` (and `memory`, `io`) and ignores those inventory items. Agents upgraded before central are asked for their inventory after the central upgrade (again every 10 minutes until it arrives), so they still get their checks.
- Agents must be 0.6.0 or later to get these checks; older agents get none. An agent downgraded below 0.6.0 has its cpu, memory and io checks retired.
- Every upgraded agent adds three checks. They alert only after a full window (5 minutes by default).
- Expect `memory` incidents with severity `critical` on hosts already at 90% or more (warning) or 95% (down), and on hosts with recent OOM kills or memory pressure of 40% or more. Add `discovery.memory` or rules before upgrading the agents, or start with `discovery.severity: { memory: warning }`.
- Rolling central back below 0.6.0: first delete UI discovery rules and discovery decisions of kind cpu, memory or io, and remove the `discovery.cpu|memory|io` blocks, host-kind rules and host-kind agent checks from the config repository (an older central decodes config strictly). After the rollback, expect `<host>:cpu:cpu`-style checks until those agents are downgraded or their inventory changes.
- **0.6.1** adds a default `max_ms` (slower is degraded) to `defaults`, `defaults.by_type` and `defaults.overrides` ([Default max_ms](#http)), and a validation warning when a `max_ms` is not below its timeout. No migration. Upgrade central and uptight-web only: no agent upgrade is needed, because agents and `run_from` probes receive the effective value in fields they already understand. Commit `max_ms` under `defaults` only once every central node runs 0.6.1 (a 0.6.0 node rejects that revision, as does an older `uptight validate` in the config repository's CI), and remove it before rolling back. An older uptight-web just shows no "Degraded when slower than" line.

### Upgrading to 0.5

- **Migration 00010** runs automatically when the new `uptight` starts. It adds the column `incidents.escalations` (catalog-only, nothing is rewritten) and three tables (`escalation_chains`, `escalation_sends`, `oncall_overrides`), and widens two CHECK constraints (`incident_events.kind` gains `escalation`, `ui_objects.kind` gains `escalation` and `oncall`). The constraint swaps scan `incident_events` and `ui_objects`; each lock is waited for at most 5s, and a node that times out exits and is restarted.
- A mixed 0.4/0.5 cluster is **unsupported**: stop every node, upgrade them all, then start them. Commit `escalations:`, `oncall:` and `escalation:` only once every node runs 0.5, because a 0.4 node rejects the revision.
- Incidents already open at the upgrade have no escalation names; they start escalating only if they later change level (for example warning to down), when they pick up their rules' escalations, as described under Edge cases. No agent upgrade is needed.
- **Downgrading to 0.4:** delete every UI escalation and on-call rotation and remove `escalation:` from UI alert rules (Settings), and remove `escalations:`, `oncall:` and `escalation:` from the config repository. Otherwise central does not start; recover with the SQL in [Recovery: central will not start because of a UI object](#recovery-central-will-not-start-because-of-a-ui-object), using `kind = 'escalation'` / `kind = 'oncall'`. The database stays at migration 10 (there is no operator down migration); pending escalation messages are sent once by 0.4 without the `ESCALATION` prefix.

### Upgrading from 0.3

- Migrations 00005 to 00009 run automatically when the new `uptight` starts. A migration lock makes nodes that start together wait for each other.
- **Migration 00009** adds four nullable columns (`results.value`, `results.value2`, `results_hourly.max_value`, `results_hourly.max_value2`). They are catalog-only, so nothing is rewritten. It waits at most 5s for each table lock. While a `pg_dump`, a long query or an anti-wraparound vacuum holds `results`, every node exits with `lock timeout` and restarts every ~10s until that holder finishes, and only the dead-man switch alerts during that time. Do not upgrade during a backup window. Check first with `SELECT pid, now() - xact_start AS age, left(query, 60) FROM pg_stat_activity WHERE pid IN (SELECT pid FROM pg_locks WHERE relation IN ('results'::regclass, 'results_hourly'::regclass));` and `SELECT * FROM pg_stat_progress_vacuum;`. Disk usage history starts at the upgrade, and earlier hours show no usage. No agent upgrade is needed: agents 0.3.5 and later already send the disk measurement, and older agents have no disk checks. Agents may be upgraded before or after central.
- The new server.yaml keys (`ha.*`, `deadman.*`) are optional. Without them a node uses its hostname as `node_id` and `http://<hostname>:<listen port>` as `advertise_url`, and a single node works as before (it simply always leads).
- A 0.3 binary rejects a 0.4 `server.yaml` that uses the new keys (server.yaml is decoded strictly). To roll back, delete those keys first.
- Upgrade all nodes of a cluster together: a mixed 0.3/0.4 cluster is unsupported.
- The MCP server (`/mcp`) is off after an upgrade: server.yaml is never rewritten. Add an `mcp.tokens` entry to turn it on ([MCP server](#mcp-server)).
- Downgrading to 0.3.x: delete the `mcp:` block from /etc/uptight/server.yaml first; 0.3 rejects unknown keys.
- **0.4.2** makes certificate-expiry warnings sticky for 1 hour ([cert](#cert)); a renewed certificate's incident now resolves about an hour after the last warning. No migration and no agent upgrade; agents of any 0.4 version work, before or after central. During a rolling upgrade each leader change forgets the sticky warnings (at most one resolve and reopen per affected check), and a 0.4.1 leader does not keep them.
- **0.4.3** lowers the built-in certificate warning from 21 to 5 days and adds `cert_warn_days` to `defaults`, `by_type` and `overrides` ([Certificate warning days](#http)). No migration. `basic_auth` is new on http and http-flow checks.
  - Each warning with 5 to 20 days left resolves once after the upgrade, with one resolved notification per check. To keep 21 days with no resolve burst, commit `defaults: { cert_warn_days: 21 }` just before upgrading: the 0.4.2 leader rejects that revision (uptight-config goes down and the previous revision keeps running), and the first 0.4.3 leader applies it at startup.
  - Upgrade every node together, and use `cert_warn_days` and `basic_auth` only once every node runs 0.4.3: a 0.4.2 node cannot load them.
  - `uptight validate` and config apply now warn about match values that can never match (an unknown `type`, `severity` or alert `level`, such as `type: [any]`). They are warnings only: a config that applied before still applies.
  - A `cert.warn_days` of 0, a negative value or more than 3650 was accepted before (0 and negative meant 21) and now stops central from loading any config, even the last applied revision. Before upgrading, run the 0.4.3 binary's `uptight validate --secrets-file … <config checkout>`, and find UI checks with a negative value with `SELECT name, spec FROM ui_objects WHERE kind = 'check' AND retired_at IS NULL AND spec ~ 'warn_days:\s*-';` and fix them in the UI (UI rows never hold 0). If central already does not start, see [Recovery: central will not start because of a UI object](#recovery-central-will-not-start-because-of-a-ui-object).
  - Agents up to 0.4.2 keep 21 days for agent http and health-URL checks until they are upgraded; their warnings stay sticky as in 0.4.2 and the check page shows 21. Agents with such checks receive one new assignment after central is upgraded. Agents may be upgraded before or after central: a 0.4.3 agent under a 0.4.2 central uses 5 days for these checks until central is upgraded, and the 0.4.2 central still holds those warnings.
- Downgrading from 0.4.3: first delete every UI check that uses `basic_auth` (a 0.4.2 central cannot load them and would show their stored text, password included), and remove `cert_warn_days` and `basic_auth` from the config repository; otherwise central does not start.

### Upgrading to 0.5

0.5.0 adds [run_from](#running-outside-checks-from-agents-run_from). It has no database migration.

1. Upgrade every central node (in a cluster, all of them) and uptight-web to 0.5.0 before any check uses `run_from`. Config decoding is strict: an older central rejects the key and cannot load the config, and an older uptight-web shows a run_from Test now wrongly.
2. Then upgrade the agents that will probe. Agents that are not probing locations are unaffected and need no upgrade. An older agent that matches `run_from.agents` receives nothing new and shows as an unknown location (`agent <host> runs <v>; run_from needs 0.5.0`).
3. To roll central back below 0.5.0, first remove every `run_from` from the config repository and from UI checks: an older central rejects the key and will not load the config.

## Nix and NixOS

`flake.nix` builds the three programs and has NixOS modules that run them the way the .debs do: same ports (central 8090, uptight-web 8091, status page 8092 when set), same config keys, same state directories, exit 78 with `RestartPreventExitStatus=78`, and the same hardening. It is laid out like the team's other flakes (cyclopsd, flumed, haproxy-debugger): `nixpkgs`, `systems` and `devenv` inputs, `packages`, `devShells` and `nixosModules`. The Jenkins/deb path above is unchanged.

### Packages

```sh
nix build github:uptight-io/uptight#uptight-agent      # also #uptight (default) and #uptight-web
nix run github:uptight-io/uptight#uptight-agent -- version
```

The version is the Makefile's `VERSION`. go.mod needs Go 1.27, which only nixos-unstable has, so the flake's `nixpkgs` is unstable: do not set `inputs.uptight.inputs.nixpkgs.follows` to an older nixpkgs (the build fails without `go_1_27`). The modules always use the flake's own packages, so a host on stable NixOS still gets them.

### Adding the flake

```nix
{
  inputs.uptight.url = "github:uptight-io/uptight/<rev>";   # a release commit, see Upgrading
  # private repo: nix.settings.access-tokens = [ "github.com=<token>" ], or
  # inputs.uptight.url = "git+ssh://git@github.com/uptight-io/uptight?rev=<rev>";

  outputs = { nixpkgs, uptight, ... } @ inputs: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      specialArgs = { inherit inputs; };
      modules = [ ./configuration.nix ];
    };
  };
}
```

Then `imports = [ inputs.uptight.nixosModules.uptight-agent ];` in the host's configuration, the same way the team's other flakes are consumed (`.uptight` and `.uptight-web` for central, `.default` for all three; importing `.default` and a single module together is harmless). Build once and push to the team's binary cache, or build on the deploy host, rather than compiling Go on every agent host.

### Upgrading

1. Pin the input to a release commit, the "Version X.Y.Z" commit (`github:uptight-io/uptight/<rev>`), not the moving branch: a build from any other commit reports the last release's `VERSION`.
2. Follow the same order as the debs: bump `uptight` in the central and web hosts' lock (`nix flake update uptight`) and switch, then bump the agent hosts. Read the release's "Upgrading to" notes above first.
3. `nix flake update` with no argument also bumps `uptight`, so on agent hosts update other inputs by name.
4. [Agent upgrades](#agent-upgrades) from central are for the .deb only: the NixOS module ships no upgrade unit, so its agents show *manual* in Fleet. Upgrade them with flake bumps as above, or with `system.autoUpgrade`.

### Agent host (main use case)

```nix
{
  imports = [ inputs.uptight.nixosModules.uptight-agent ];
  services.uptight-agent = {
    enable = true;                       # central_url: https://uptight.example.com
    enrollmentTokenFile = config.sops.secrets.uptight-enrollment-token.path;
    settings.tags.role = "web";
  };
}
```

| Option | agent.yaml / .deb file |
|---|---|
| `centralUrl` | `central_url` |
| `enrollmentTokenFile` | `enrollment_token` (as `UPTIGHT_ENROLLMENT_TOKEN`, never in agent.yaml) |
| `secretsFile` | `secrets_file` (named as `/run/credentials/uptight-agent.service/secrets`) |
| `settings.tags`, `settings.probes.{allow_hosts,secret_hosts,allow_loopback,allow_link_local}`, `settings.discovery_interval`, `observe_interval`, `long_running`, `aws_metadata`, `allow_insecure_http`, `ca_file`, `state_dir` | the same keys; any other agent.yaml key may be set too |
| `environmentFile` | `/etc/uptight/agent.env` (`UPTIGHT_SECRET_*`); unlike the deb's, the file must exist |

- `/etc/uptight/agent.yaml` is rendered from these options as a root-owned 0600 file, as on Ubuntu, so `sudo uptight-agent test` works with no `-c`. Unset settings are left out and the agent's own defaults apply.
- pm2 apps are found when pm2 is installed system-wide (`environment.systemPackages = [ pkgs.pm2 ];`) or sits next to the node that runs it, as `/usr/bin` on Ubuntu. Per-user profiles (`/etc/profiles/per-user/<user>`) are not searched.
- QA: `centralUrl = "http://uptight.qa.example.com"; settings.allow_insecure_http = true;`.
- State is in `/var/lib/uptight-agent` (`agent.key`, `assignment.json`, `buffer/`), so a host moved from the .deb keeps its identity. The token is only needed until the agent has `agent.key`.
- Logs: `journalctl -u uptight-agent` (tagged `uptight-agent`, as on Ubuntu). There is no `-log-file` or logrotate.
- Exit 78 means the same as on Ubuntu: `systemctl status uptight-agent` names the problem; fix the configuration and `nixos-rebuild switch`.

### Central and web on one host

The smallest working setup needs no secret manager:

```nix
{
  imports = [ inputs.uptight.nixosModules.default ];
  services.uptight = {
    enable = true;
    database.createLocally = true;       # PostgreSQL 16+, peer auth over the Unix socket
  };
  services.uptight-web.enable = true;
}
```

It runs [built-in sign-in](#built-in-sign-in), the default: uptight-web is at `http://localhost:8091` (from your own computer, `ssh -L 8091:localhost:8091 <host>`), which is central's `public_url` by default. The first admin's one-time setup link is in central's journal; or make one and open the link it prints:

```sh
journalctl -u uptight -o cat | grep setup_url            # the user admin's link, valid 1 hour
sudo uptight-hub users setup-link --admin <your-name>   # prints http://localhost:8091/auth/setup#…
```

For a real install, name your secrets, your config and the address people open. uptight-web reads how people sign in and `public_url` from the hub, so they are hub settings:

```nix
{
  imports = [ inputs.uptight.nixosModules.default ];
  services.uptight = {
    enable = true;
    database.createLocally = true;
    enrollmentTokenFile = config.sops.secrets.uptight-enrollment-token.path;
    configDir = ./uptight-config;         # or settings.config.git = { url = ...; }
    settings.public_url = "https://uptight.lan:8091";   # alert and setup links; what people open
  };
  services.uptight-web = {
    enable = true;
    listen = "0.0.0.0:8091";              # serves https itself (a self-signed certificate)
    openFirewall = true;
  };
}
```

- **Generated secrets.** In native mode, with no file named, `uptight-keygen.service` generates three files once (with uptight-web on the same host the relay token in header mode too), before central and uptight-web start: `/var/lib/uptight/api-token`, `/var/lib/uptight/auth-secret-key` (base64 of 32 bytes) and `/var/lib/uptight/web-token` (the relay token). They are owned by `uptight`, mode 0600, and never replaced. Setting `apiTokenFile`, `authSecretKeyFile` or `webTokenFile` (or `settings.auth.secret_key`, `settings.auth.web_tokens`) uses yours instead. `UPTIGHT_API_TOKEN` or `UPTIGHT_AUTH_SECRET_KEY` in `environmentFile` win over the generated files; `UPTIGHT_WEB_TOKEN` there does not, so set `webTokenFile` to use your own relay token.
- **Back up `/var/lib/uptight/auth-secret-key`** with the database, apart from it: losing it means resetting everyone's two-factor ([The secret key](#the-secret-key)). Hubs of one cluster need the same `apiTokenFile`, `authSecretKeyFile` and `webTokenFile`: name shared files. A uptight-web on another host needs a copy of the hub's relay token as its `webTokenFile`.
- **`uptight-hub`** runs uptight's `users`, `tokens` and `auth` commands with the hub's server.yaml, environment and secrets, as user `uptight` (which PostgreSQL peer auth needs with `database.createLocally`). Run it with sudo. It reads `services.uptight.environmentFile` the way systemd reads an `EnvironmentFile=`, never as a shell script: values are literal (no `$VAR` or `$(…)` expansion), and one pair of surrounding quotes is stripped. Only `UPTIGHT_*` variables are read; any other line is ignored with a warning. As in the unit, the environment file comes first and the credential files override it. `${secret:name}` values in the `auth` block resolve only from `UPTIGHT_SECRET_*` in `environmentFile`, not from `secretsFile`.
- **`settings.public_url`** must be exactly what people type in the browser. It defaults to `http://localhost:<port>` only while uptight-web runs on the same host on a loopback `listen`; with a non-loopback `listen`, or without uptight-web, set it, or `nixos-rebuild` fails in native mode. Use `https://<host>:<port>`: uptight-web then serves https itself ([Built-in https](#built-in-https)); `services.uptight-web.tls` (`auto`, `on`, `off`) and `tlsCertFile`/`tlsKeyFile` (your own certificate, passed with `LoadCredential=`) control it. The self-signed certificate is kept in uptight-web's state directory, `/var/lib/uptight-web`. The unit has no reload: `LoadCredential=` copies the files at start, so with ACME set `security.acme.certs.<name>.reloadServices = [ "uptight-web" ]`, which then restarts it.
- **Plain http on a LAN** (last resort): `services.uptight.settings.auth.allow_http = true` with `settings.public_url = "http://192.168.1.10:8091"` and a matching uptight-web `listen`. Without it, a plain-http `public_url` that is not loopback fails `nixos-rebuild` in native mode.
- **Built-in sign-in is the hub's default** (`settings.auth.mode = "native"`), and uptight-web follows the hub. Your own `settings.auth.mode` wins. In native mode, `nixos-rebuild` fails without a `public_url`, a secret key or a relay token, instead of central exiting 78.
- **A sign-in proxy instead:** `services.uptight.settings.auth.mode = "header"`, with `settings.auth.header.identity_header`, `default_user`, `groups_header` and `proxy_addrs` as needed ([Use a sign-in proxy instead](#use-a-sign-in-proxy-instead)). uptight-web then has no sign-in of its own: keep its `listen` on 127.0.0.1 behind the proxy, or set `settings.auth.header.proxy_addrs` to the proxy's address; a non-loopback `listen` without them warns. Header mode needs your own `apiTokenFile` (nothing is generated), but with uptight-web on the same host the relay token is still generated. Set `public_url` to the proxy's address for the Origin check.
- **The api_token** doesn't open `/api/` in native mode unless `settings.auth.api_token_access = "admin"`; use tokens from Settings → Tokens (or `sudo uptight-hub tokens create`). uptight-web never gets the API token.
- The removed options `services.uptight-web.auth`, `publicUrl`, `allowHttp`, `apiTokenFile`, `identityHeader`, `defaultUser` and `services.uptight.allowHttp` fail evaluation with the setting to use instead ([Upgrading to 0.13](#upgrading-to-013)). Setting one of the old variables in `services.uptight-web.extraEnvironment` fails too.
- Central needs a database: `database.createLocally`, `databaseUrlFile`, `settings.database_url` (no password) or `UPTIGHT_DATABASE_URL` in `environmentFile`. With none, `nixos-rebuild` fails instead of central exiting 78.
- Ports: central `settings.listen` (127.0.0.1:8090), uptight-web `listen` (127.0.0.1:8091), and `statusListen` (off unless set, e.g. 127.0.0.1:8092). Only `statusListen` is meant to be public.
- `services.uptight.settings` is server.yaml. The config comes from exactly one of `configDir` and `settings.config.git`. A `configDir` given as a Nix path is copied into the store and checked with `uptight validate` at build time (`validateConfig`), so a config error fails `nixos-rebuild` instead of central; a string path (for example `"/etc/uptight/config"`) is used in place. With neither, central gets the deb's starter config.
- `openFirewall` only makes sense with a non-loopback `listen`.
- On the same host, uptight-web's `webTokenFile` and `apiUrl` default to central's relay token file and port, so uptight-web never holds the API token.
- Central runs as the static user `uptight` (home `/var/lib/uptight`, git workdir `/var/lib/uptight/config`); uptight-web runs with a dynamic user and the state directory `/var/lib/uptight-web`.

### Secrets

Every `*File` option takes a runtime path, for example from sops-nix (`config.sops.secrets.<name>.path`) or agenix (`config.age.secrets.<name>.path`). Never use a Nix path literal such as `./token`, which would copy the secret into the world-readable store; the modules refuse relative paths. The files are passed with systemd `LoadCredential=`, so they may be root-owned 0400. Restart the service after rotating a secret (for example sops-nix `restartUnits`). Tokens put in `settings` land in the store: `settings.api_token` is an error, `settings.mcp.tokens`, `settings.auth.secret_key` and token entries in `settings.agents.enrollment_tokens` and `settings.auth.web_tokens` warn.

| Option | Variable |
|---|---|
| `services.uptight.apiTokenFile` | `UPTIGHT_API_TOKEN` (in native mode, generated into `/var/lib/uptight/api-token` when unset) |
| `services.uptight.enrollmentTokenFile` | `UPTIGHT_ENROLLMENT_TOKEN` (an enrollment token named `env`) |
| `services.uptight.mcpTokenFile` | `UPTIGHT_MCP_TOKEN` |
| `services.uptight.webTokenFile` | `UPTIGHT_WEB_TOKEN` (a relay token named `env`; without `settings.auth.web_tokens`, in native mode or with uptight-web on the same host, generated into `/var/lib/uptight/web-token` when unset) |
| `services.uptight.authSecretKeyFile` | `UPTIGHT_AUTH_SECRET_KEY` (`auth.secret_key`, which encrypts two-factor secrets; in native mode without `settings.auth.secret_key`, generated into `/var/lib/uptight/auth-secret-key` when unset) |
| `services.uptight.databaseUrlFile` | `UPTIGHT_DATABASE_URL` |
| `services.uptight.deadmanUrlFile` | `UPTIGHT_DEADMAN_URL` |
| `services.uptight.secretsFile`, `services.uptight-agent.secretsFile` | `secrets_file` |
| `services.uptight-agent.enrollmentTokenFile` | `UPTIGHT_ENROLLMENT_TOKEN` |
| `services.uptight-web.webTokenFile` | `UPTIGHT_WEB_TOKEN` |
| `services.uptight-web.tlsCertFile`, `tlsKeyFile` | `UPTIGHT_WEB_TLS_CERT`, `UPTIGHT_WEB_TLS_KEY` (the paths of the credential copies) |
| `environmentFile` (each module) | anything else, e.g. `UPTIGHT_SECRET_*`, `UPTIGHT_NODE_ID`, `UPTIGHT_ADVERTISE_URL` |

### Development

`nix develop --no-pure-eval` opens the devenv shell (Go 1.27, gopls, Node 22, PostgreSQL, jq, make; `CGO_ENABLED=0`, `GOTOOLCHAIN=local`). devenv needs `--no-pure-eval`, also for `nix flake check --no-pure-eval`.

### Checks and the VM test

`nix flake check --no-pure-eval` builds the three packages, runs the `cmd/uptight` and `cmd/uptight-agent` Go tests with `-short` (`checks.<system>.go-tests`; the packages hosts build skip them; `make test` covers `internal/`), checks that the Makefile and `web/package.json` versions agree (`version-sync`) and evaluates the modules (`module-eval`, works on macOS). On Linux it also has `checks.<system>.nixos`, a three-VM NixOS test (central with a local PostgreSQL, uptight-web and an agent that enrolls and discovers a pm2 app, and the first admin's logged setup link; central and uptight-web serving the LAN over built-in https; and an agent with no token that exits 78 and stays stopped). It needs a Linux builder with KVM: `nix build -L .#checks.x86_64-linux.nixos`.

### Updating hashes

After `go.sum` or `web/package-lock.json` changes, run `make nix-hashes` (it refreshes `vendorHash` and `npmDepsHash`) and commit `flake.nix`. Bump the version only in the Makefile and `web/package.json`/`package-lock.json`, as for the debs; `checks.*.version-sync` fails when they disagree.

## High availability

> **Pro edition.** The open source build runs one node per database. A second node started against the same database waits two lease TTLs for the lease (long enough to take over from a node that just stopped), then exits with status 78 and `another Uptight node holds the leader lease`. Nothing is forwarded between nodes. The rest of this section, `make up-ha` and the `ha` compose profile describe the Pro build.

Run N identical nodes behind a load balancer, each running `uptight` (and, if you like, `uptight-web`), all on one PostgreSQL database. Every node accepts API requests, agent pushes and UI traffic.

**Leader election.** One node at a time is the leader. It holds a lease row in the database, on the database clock, with an `epoch` that grows with every new leader. The leader renews the lease every `ha.renew_every` (2s) for `ha.lease_ttl` (10s), and demotes itself before the lease can expire if renewals fail. After a crash another node takes over in about 12s. After a clean stop (`systemctl stop uptight`), the leader releases its lease before it drains HTTP, so a takeover takes about one `renew_every` plus the time needed to finish the notifications in flight. Uptight's database connections set `idle_in_transaction_session_timeout=5s`, so a leader that dies inside a transaction cannot block a takeover for longer than that.

**What only the leader does:** the scheduler (outside checks), evaluation, the dispatcher and reminders, the sweep (silent agents, mute reload, hold release, orphan resolve), partition maintenance, the dead-man heartbeat, and config apply and recording (`config_revisions`, the `config.reload` audit entry, `uptight-config`). Every write that creates or changes notification state re-checks the lease epoch in the same transaction, so a deposed leader cannot send or record an alert. **Every node** runs migrations (under a lock), the startup partition maintenance (under an advisory lock), HTTP, the election, its `cluster_nodes` heartbeat and the config poll (the leader reloads; a follower dry-runs).

**Followers forward.** A follower holds no runtime: it reverse-proxies every `/api/`, `/agent/v1/` and `/mcp` request to the leader's `advertise_url`, adding `X-Uptight-Forwarded: <node_id>`, `X-Uptight-Cluster` (an HMAC of the shared `api_token`) and `X-Forwarded-For`. Errors from this path:

- 503 `{"error":"not leader"}`: no leader is known yet, or a forwarded request reached a node that is not the leader;
- 503 `{"error":"not ready"}`: this node holds the lease but is still loading its state;
- 502 `{"error":"leader unreachable"}`: the leader's `advertise_url` did not answer.

`GET /healthz` does not depend on leadership, so every node is a valid load-balancer target. `GET /api/v1/cluster` is answered by each node itself: its role, the leader as it knows it, every node seen in the last 24 hours, and the dead-man status.

**Requirements:**

- every node shares the same `api_token`;
- every node has the same `mcp.tokens` and `maintenance.tokens`, and the same `public_url`, `auth:` block, secret key and relay tokens (Settings → Config flags a node whose auth settings differ). Every uptight-web reads `auth.mode` and `public_url` from whichever node answers, so they must agree;
- every node runs the same version;
- every node has an `advertise_url` the other nodes can reach (listen on a routable address, not `127.0.0.1`), and a unique `node_id`;
- a `config.dir` source must be identical on every node; use `config.git` instead.

**Follower dry-run.** On each poll tick a follower validates the last applied config revision with its own secrets, without applying it. The result is in `cluster_nodes` and on Settings → Config's node list. A node that could not take over (for example, its secrets file lacks a secret) shows `config_ok: false` before a failover needs it.

**Database failover.** Use a multi-host DSN with `target_session_attrs=read-write&connect_timeout=5`, for example `postgres://uptight:pw@db-a,db-b/uptight?target_session_attrs=read-write&connect_timeout=5`. If the database is unavailable for longer than about 7s, evaluation and the dead-man pings stop. This is correct behavior, because Uptight cannot see anything while the database is down. Delivery is at-least-once across a failover: a notification the old leader sent but could not mark as sent is sent again by the new leader. With asynchronous replication, a database failover can also lose recent sends, which are then sent again; use Patroni `synchronous_mode` to avoid that.

**Network.** Node-to-node traffic is plain HTTP and carries agent keys, the API token, API tokens and, with built-in sign-in, session tokens. Keep it on a private network.

**Load balancer.** Agents need `client_max_body_size 16m` and `proxy_read_timeout 60s` (nginx), as in the compose `lb` service.

## Writing checks

Every check needs `name`, `type`, `env` and `severity` (`critical`, `warning` or `info`). Names match `^[a-z0-9][a-z0-9._-]{0,62}$`. Decoding is strict: an unknown key anywhere is an error. Optional per-check keys: `interval`, `retry_interval`, `timeout`, `fail_threshold`, `recovery_threshold`, `config_quiet` ([Quiet after a config change](#quiet-after-a-config-change)), `intermittent` ([Intermittent failures](#intermittent-failures)), `tags`, `services`, `extra_channels`. Every `services:` entry on a check and every `match.service` in an alert rule must name a service defined under `services:` (single-file `uptight test` skips this check).

**Unknown results.** A check reports `unknown` when it could not look: a hung mount, a stale process observation, a failed `systemctl show`, a missing secret. While the check has no open incident (an INTERMITTENT warning does not count), an unknown result counts as a warning, so `fail_threshold` unknown results in a row open a warning incident whose message starts with `no data:`; it resolves when the check is up again. A check with an open incident is left as it is: unknown results never lower or resolve it. An open INTERMITTENT warning is the exception: the `no data:` warning then supersedes it. History keeps the raw `unknown`. The checks of a silent agent are shown as unknown without any result, so they open nothing; the agent's heartbeat alerts instead.

Defaults: interval 60s, retry interval off (`0s`), timeout 10s, fail threshold 2, recovery threshold 2, max redirects 10, certificate warning 5 days before expiry (`cert_warn_days`), no response-time limit (`max_ms`). Any non-up result counts toward the fail threshold, and when that many non-up results in a row are reached the check is confirmed at the worst status among them (down if any was down, otherwise warning). Override order, most specific last: built-in, `defaults`, `defaults.by_type[type]`, `defaults.overrides[]` (in order), the check itself. `cert_warn_days` can be set in `defaults`, `defaults.by_type` and `defaults.overrides`, but not on a check: there, use `cert.warn_days`, which always wins. `max_ms` can be set in `defaults`, `defaults.by_type` and `defaults.overrides`, but not on a check: there, use `expect.max_ms` (in a flow, each step's), which always wins ([Default max_ms](#http)). `uptight test` and the web UI's Test now run a check for at most 30s, so a check whose interval or timeout is longer is cut off at 30s there (see [Test now and Run now](#test-now-and-run-now)).

**Faster rechecks while failing (`retry_interval`).** Set `retry_interval` (at any level: `defaults`, `defaults.by_type`, `defaults.overrides`, `checks` or `agent_checks`; `0s` turns an inherited default off) to rerun a failing check sooner instead of waiting for `interval`, so outages confirm and recover faster without polling healthy checks every few seconds:

- **Down only:** `retry_interval` runs only while the check's latest result is `down`. Warnings (including `max_ms` slowness, slow reads, certificate warnings and disk forecast warnings) and `unknown` results never retry faster and keep `interval`. Once a check returns `up` or `warning`, the next run returns to `interval`.
- **Must be below `interval`:** validation warns when a positive `retry_interval` is not shorter than `interval`, and the scheduler keeps `interval`.
- **Agents and probes:** `run_from` probes, `agent_checks` and discovered checks receive `retry_interval_ms` from central (agents clamp to at least `1s`, and signal an early push when `retry_interval` is shorter than `agents.push_interval` or on transitions out of `down`). Older agents ignore `retry_interval_ms` and run at `interval` until upgraded. Unscheduled checks (`internal`, `vulnerability`, `agent` heartbeat and passive data sources) ignore `retry_interval`.

### http

```yaml
- name: www
  type: http
  env: prod
  severity: critical
  url: https://www.example.com/
  method: GET                  # default
  basic_auth: { username: monitor, password: "${secret:www_basic_pass}" }
  expect:
    status: [200, 301]
    body_contains: "Welcome"
    body_regex: 'build \d+'
    headers: { content-type: "text/html" }
    json: { "$.status": "ok", "$.items": "not empty" }
    max_ms: 1500
    zip: true                  # optional: body must open as a zip archive
  follow_redirects: true
  max_redirects: 10
  insecure_skip_verify: false
  cert: { warn_days: 14 }      # optional; default from defaults.cert_warn_days, else 5; every TLS host touched, redirects included
```

**Certificate warning days.** An `http`, `http-flow` or `cert` check warns when a certificate expires within its effective warn days. Set them per environment with `cert_warn_days`:

```yaml
defaults:
  cert_warn_days: 5
  overrides:
    - match: { env: prod }
      cert_warn_days: 14
```

The value is a whole number of days from 1 to 3650. Precedence: the built-in 5, then `defaults.cert_warn_days`, then `defaults.by_type[type]`, then each matching `defaults.overrides` entry in order; a check's own `cert.warn_days` always wins. Check types without certificates (`tcp`, `ping`, `dns`, disk and process checks without a health URL) ignore it, with no warning. Agent http and health-URL checks get the value from central. Agents up to 0.4.2 keep 21 days until they are upgraded, and the check page then shows 21. In `by_type` and `match.type`, agent http checks are `agent-http`, and health-URL checks use their process type (`pm2`, `java`, `node`, `systemd`). The check page's Settings list shows the effective value (`Certificate warning: N days before expiry`), so you can see which override applied.

**User-Agent.** Every request names Uptight as the client: `User-Agent: Uptight (+https://uptight.io)`. Some sites (Wikipedia, some CDNs) answer Go's default `Go-http-client/1.1` with a 403. A `User-Agent` in the check's or step's `headers` replaces it.

**Zip downloads (`expect.zip`).** Set `zip: true` under `expect:` on an `http` check or an `http-flow` step (not `HEAD` requests or agent checks; `run_from` checks require an agent supporting `expect.zip`) to verify that the downloaded response opens as a valid zip archive and its entry headers are intact (without decompressing zip-bomb payloads). Downloads with `expect.zip: true` allow up to 32 MiB instead of the 1 MiB plain-body cap and fail down when exceeded or corrupt (even when slower than `max_ms`). Passing runs keep the file count and download size in the status line and `Recent results` (for example `200 · 42ms · 3 files, 1.2 KiB`).

**Phase timings and download size.** Every `http`, `http-flow`, `agent-http`, `run_from` HTTP and health-URL run measures the request phase durations (`DNS`, `connect`, `TLS`, `wait` / time to first byte, and `download`) and the downloaded body size (`bytes`), stored per run and averaged per hour in `results_hourly` (**migration 00020**, nullable catalog-only columns with a 5s lock timeout). The check page shows them on **Latest run**, **Recent results**, flow steps, **Test now** and **Run now**, and charts them on the **History** tab (**Response phases** stacked bars and **Download size**). Older agents simply omit `timing` until upgraded.

**Basic authentication.** `basic_auth: { username, password }` logs in with HTTP Basic authentication. Uptight builds the `Authorization: Basic` header from `username` and `password`, so never base64 anything yourself.

- Migrating: replace a hand-written `headers: { Authorization: "Basic …" }` with `basic_auth`. Validation warns about hand-encoded Basic headers.
- Put the password in a secret (`password: "${secret:name}"`). A literal password works, but validation warns, and it is stored as written in the database.
- `password: ""` is a username-only login. The username may not contain `:`.
- `basic_auth` and an `Authorization` header on the same request is an error. This applies on the same check or step, and also to a flow's check-level `basic_auth` with a step's `Authorization` header: put `basic_auth` on the individual steps instead.
- In `http-flow`, a check-level `basic_auth` is sent by every step, and a step's own `basic_auth` wins. Flow variables (`${name}`) work only in a step's own `basic_auth`.
- The credentials go only to the URL's host. They are dropped when a redirect goes to another host (subdomains of the first host keep them, as Go's HTTP client does), and on a redirect from `https` to `http`.
- `basic_auth` on an `http://` URL, or with `insecure_skip_verify`, sends the password unprotected. Prefer `https` with a verified certificate.
- The password and its base64 form are scrubbed from results and alerts, and shown as `'[redacted]'` in the web UI, the API, exports and MCP. When you edit a UI check, leave `password: '[redacted]'` (with the quotes) to keep the stored password (same username, same place, same URL host, port and scheme), or type a new one.
- Agent checks cannot use `basic_auth` yet.

**Slow is degraded, not down.** Each request (each step of a flow) has the check's `timeout`. What happens when it runs out depends on how far the server got:

| The server… | Result |
|---|---|
| never answered (no connection, no status line and headers, or headers and then not a byte of the page within `timeout`) | **down**: `timed out after 16s` |
| answered with an expected status and started sending the page, but did not finish within `timeout` | **warning** (degraded): `is slow: it answered 200 but did not finish loading within 16s` |
| answered with an unexpected status (say 502), finished or not | **down** |
| finished, but slower than its max_ms (`expect.max_ms`, else the `max_ms` default) | **warning**: `took 17.2s (limit 10s)` |

A half-loaded page is not checked for `body_contains`, `json`, `headers` or `extract`, and a flow stops at that step, since later steps would act on it. Debouncing and flap protection apply to warnings as to downs: `fail_threshold` warnings in a row open a warning incident, a later down escalates it (and starts escalation chains whose levels include down), and a check that keeps switching between up and warning (more than 4 confirmed changes in 30 minutes) is [flapping](#storm-grouping-and-flapping): one FLAPPING alert, then nothing for it until it has been stable for 30 minutes. To keep degraded checks off the pager, route with `level: [down]` on the paging rule.

**Default max_ms.** To make every http check degraded when it is slower than a limit, set `max_ms` once instead of `expect: { max_ms: … }` on every check:

```yaml
defaults:
  by_type:
    http:      { timeout: 30s, max_ms: 16000 }
    http-flow: { timeout: 30s, max_ms: 16000 }
```

- The value is whole milliseconds from 1 to 3600000. There is no built-in limit.
- Precedence: `defaults.max_ms`, then `defaults.by_type[type]`, then each matching `defaults.overrides` entry in order. A check's own `expect.max_ms` always wins. In an `http-flow`, each step without its own `expect.max_ms` inherits the default, and a step with one keeps it.
- **max_ms must be below the timeout.** A request is cut at `timeout` and reported down (`timed out after 16s`), so a `max_ms` equal to or above the timeout can never fire: with `max_ms: 16000` keep `timeout` above 16s (the example uses 30s). Validation warns about this for checks, flow steps, agent http and tcp checks, and agent checks and discovery rules with a `health_url`, whether the value is the check's own or inherited. Each object gets at most one line; when a default causes it for several git objects you get one `defaults:` line naming the first few, and when more than 5 git checks set the same `expect.max_ms` one `checks:` line. A check or discovery rule edited in the web UI always gets its own line, so the editor's Validate shows it. Agent checks and discovery rules whose timeout or max_ms depends on an `env`, `tags` or `check` override get no warning, because their value depends on the host.
- It applies to `http`, `http-flow`, `tcp`, `ping`, [run_from](#running-outside-checks-from-agents-run_from) probes, agent http and tcp checks, and checks with a `health_url` (in `by_type` and `match.type`: `agent-http`, `agent-tcp`, and the process types `pm2`, `java`, `node`, `systemd`). Agents receive the effective value from central. `cert`, `dns`, disk, cpu, memory and io checks, the agent heartbeat and process checks without a health URL ignore it, with no warning.
- Prefer `by_type`: a top-level `defaults.max_ms` also reaches tcp, ping and agent checks, whose built-in timeout is 10s.
- **Rollout.** Once a default is set, every check slower than it becomes a warning incident at once, and services and status pages that include those checks show degraded. Route warnings with `level` (`level: [down]` on the paging rule keeps them off the pager), and review the services on your status pages before enabling a broad default.
- **Exempting a check.** There is no "off" value, and an override can raise or lower `max_ms` but not clear it. Give the check its own `expect.max_ms` (it always wins), for example a value just below its timeout, or apply the default only through overrides that match the checks you want (`env`, `tags`, `type`, `check`). A negative `expect.max_ms` (which meant no limit before 0.6.1) does not exempt a check: it counts as unset, so the default applies, and validation warns about it (`0` is the same as leaving it out).
- The check page's Settings list shows the effective value exactly, for example `Degraded when slower than: 16 s` (`15999 ms` stays `15999 ms`). For an `http-flow` it reads `Degraded when a step is slower than: …` and applies to the steps without their own `expect.max_ms`.

### http-flow

Steps share a cookie jar and variables. `extract` fills variables (`${name}`) from CSS (`selector @attr`), JSON paths, regexes or headers. A failure names the step and its failing body is included, truncated, in the alert.

```yaml
- name: portal-orders
  type: http-flow
  env: prod
  severity: critical
  steps:
    - get: https://portal.example.com/login
      extract: { csrf: "input[name=_csrf] @value" }
    - post: https://portal.example.com/login
      form: { user: "${secret:portal_user}", pass: "${secret:portal_pass}", _csrf: "${csrf}" }
      expect: { status: [200, 302] }
    - post: https://portal.example.com/api/login        # JSON login
      json: { user: "${secret:portal_user}", pass: "${secret:portal_pass}" }
    - get: https://portal.example.com/api/orders
      expect: { status: 200, json: { "$.items": "not empty" }, max_ms: 1500 }
    - get: https://portal.example.com/exports/orders.zip
      expect: { status: 200, zip: true }
    - get: https://portal.example.com/reports/daily   # behind HTTP Basic authentication
      basic_auth: { username: "${secret:portal_user}", password: "${secret:portal_pass}" }
```

### tcp

```yaml
- name: smtp
  type: tcp
  env: prod
  severity: warning
  host: mail.example.com
  port: 25
  send: "EHLO uptight\r\n"        # optional
  expect_banner: "220"           # optional
```

### ping

```yaml
- name: gateway
  type: ping
  env: prod
  severity: warning
  host: 10.0.0.1
  count: 3
```

### cert

```yaml
- name: legacy-cert
  type: cert
  env: prod
  severity: warning
  host: legacy.example.com
  port: 443
  server_name: legacy.example.com   # optional SNI
  cert: { warn_days: 14 }
```

**Certificate warnings are sticky.** This applies to `http`, `http-flow` and `cert` checks, and to agent http and health-URL checks. Agent checks are covered when the warning message names the certificate: an agent result that is both slow and cert-expiring reports the slow step and is not sticky. When a result warns that a certificate expires within the effective warn days (`cert.warn_days`, else `cert_warn_days` from defaults, else 5), the warning stays for 1 hour (longer for checks with a long interval: twice the interval plus the timeout, when that is over an hour). Up results during that time count as that warning. The check page header shows the message with `(last seen 14:02 UTC; another connection served a newer certificate)`, while Latest run, Recent results and the history chart show the raw up results. Why: a name that resolves to several load balancers, one still serving an old certificate, would otherwise open and resolve an incident every few checks. Recovery: after the stale certificate is renewed, the incident resolves about 1 hour after the last warning, then through `recovery_threshold`. This delay is intended. During that time the check counts as warning in service rollups and on status pages (degraded, or down when the service sets `min_up`), including the hour after renewal. The window bridges gaps of up to an hour (or about two check intervals for checks that run less often than every 30 minutes). If DNS caching, weighted pools or sticky sessions send the check to the stale load balancer less often than that, the warning can still resolve and reopen; fix or drain the stale load balancer. One stray warning followed by up results can still open a warning incident when `fail_threshold` is above 1. Slow-response and other warnings are not sticky. An expired certificate is down and is not sticky: while up results still count as the earlier warning, the incident escalates and de-escalates each cycle until the hour ends, then alternates down and up as before (flap detection applies). The sticky warning is kept in memory on the leader, so a restart or failover forgets it (worst case one extra resolve and reopen). This is unrelated to the `held` flag of muted incidents.

### dns

```yaml
- name: www-dns
  type: dns
  env: prod
  severity: warning
  host: www.example.com
  record: A
  resolver: 1.1.1.1:53              # optional
```

### Running outside checks from agents (run_from)

**Why.** Sometimes only the network an agent is in can reach a site: an internal health page, a QA environment, a database port behind a VPC. `run_from` runs an ordinary outside check (`http`, `http-flow`, `tcp`, `ping`, `dns` or `cert`, with all its options: `expect`, `headers`, `basic_auth`, flow steps and `extract`, cert warn days) from one or more agents instead of central. The agent builds the check with the same code central uses, so it behaves the same.

```yaml
checks:
  - name: billing-internal
    type: http
    env: qa
    severity: critical
    url: http://billing.qa.internal:8080/health
    headers: { X-Token: "${secret:billing_token}" }   # resolved on the agent
    run_from:
      agents: { host: ["app-qa-01*"], tags: { env: [qa] } }
      central: false   # default whenever run_from is present
      quorum: 1        # default: half the locations, rounded up
```

**Syntax.**
- `agents` is the same selector as a discovery rule's `on`: `host` globs and `tags` (a list of values per tag). With both set, an agent must match both. An empty selector selects no agent.
- `central: true` also runs the check from central, as a location named `central`. With `central: true` and no `agents`, the check runs from central only.
- `quorum` (an integer, at least 1) is how many locations must agree on a failure; see below. A quorum above the number of locations is lowered to it.
- `run_from` is accepted only on `http`, `http-flow`, `tcp`, `ping`, `dns` and `cert` checks. Without it nothing changes: the check runs on central.

**Locations.**
- A location is a matching agent (named by its display host) and, with `central: true`, central. At most 10 agents are used, sorted by host; when more match, the check page says so and central logs it once. Central does not count toward the 10.
- The locations are recomputed when an agent enrolls, is retired or revoked, or changes its tags, and when a config is applied. An agent picks the check up with its next push.
- Retired and revoked agents stop being locations. Silent agents and agents older than 0.5.0 stay locations, shown as unknown.
- The check stays with the outside checks on the dashboard (not under the agent's server), with a `from <host>` or `from N locations` hint. Its page has a **Locations** table (location, status, since, last result, latency, message) and a **Latest run per location** tab.

**The quorum rule.**
- Each location is debounced on its own with the check's `fail_threshold` and `recovery_threshold`, and has its own sticky certificate warning.
- The default quorum is half the locations, rounded up: 1 location → 1, 2 → 1, 3 → 2, 4 → 2.
- The check's status is the worst of down and warning that at least `quorum` locations reach (down counts as warning or worse). Otherwise it is up if any location is up, and unknown if none is.
- Stale locations count as neither failing nor up: a location with no result for 3 × interval + timeout, a silent agent, or an agent older than 0.5.0. Agent locations get two push intervals of extra slack before they count as stale, since an agent sends its results with its next push.
- **A silent probing agent never makes the check down.** Its `<host>:agent` heartbeat check already alerts. A check whose only location goes silent turns unknown with `<host>: agent <host> is silent`, and an open incident stays open until the location reports again.
- After a central restart (or a leader change), or when an agent newly matches, the check's status waits only while the locations that have not reported yet could change the outcome. A status the other locations already decide is not delayed, and a restart does not turn a down check unknown and back.
- A change of the check's status to or from unknown (for example, its only location going silent) does not count toward [flapping](#storm-grouping-and-flapping). With several locations, a silent location that was the failing one can resolve the incident, which reopens when it reports down again.
- When the last location goes away (retired, revoked, or no longer matching, with `central: false`), an open incident is resolved.
- The message names the failing locations, for example `down from 2 of 3 locations: app-qa-01: connect timeout; app-qa-02: 503`; with one location it is that location's message, prefixed with its name (`app-qa-01: …`). Alert routing, mutes, maintenance, flapping and storm grouping work as for any other check.

**Secrets.** Central never sends a secret value to an agent. `${secret:name}` in a `run_from` check is resolved on each probing agent from its `secrets_file` or `UPTIGHT_SECRET_<NAME>`, so the secret must exist on every probing host, and the target host must be in that agent's `probes.secret_hosts`:

```yaml
# /etc/uptight/agent.yaml on app-qa-01
probes:
  secret_hosts: ["billing.qa.internal"]
# /etc/uptight/secrets.yaml on app-qa-01: billing_token: <value>
```

- Restart `uptight-agent` after adding or changing a secret: the agent reads its secrets file at startup and rebuilds a probe only when its spec changes.
- A missing secret makes that location unknown with `secret <name> not set on this agent`.
- With `central: false`, central neither needs nor checks the secret. With `central: true`, central runs the check as usual, so the secret must exist on central too.
- Literal credentials (a `basic_auth` password, an `Authorization`, `Proxy-Authorization` or `Cookie` header, URL userinfo, password-like `form` or `json` fields) are sent to the probing agents as written; `uptight validate` and config apply warn about each one. Use `${secret:name}`.

**The probes policy.** The agent's `probes:` block in `agent.yaml` applies to every connection a probe makes, including each http-flow step, each redirect, a dns `resolver`, and ping and tcp targets:
- `allow_hosts`, when set, lists the host globs a probe may connect to;
- link-local addresses (169.254.0.0/16, fe80::/10, the EC2 metadata service) are refused unless `allow_link_local: true`;
- loopback and the agent host's own addresses are refused unless `allow_loopback: true` (this applies only to `run_from` probes; the agent's own tcp and http checks are unchanged);
- a probe that carries a secret connects only to `secret_hosts` (or loopback, when `allow_loopback` is set).

A refusal makes the location unknown with `probes policy: …`: the target was not measured, so it does not page. Probes ignore `HTTP_PROXY` and `HTTPS_PROXY`. A dns check without `resolver` uses the agent's system resolver. Ping uses raw ICMP when the agent runs as root (it does by default). The agent still runs no commands.

**Security.** `run_from` makes every matching agent an HTTP and TCP client (any method, headers, body, tcp `send`) for whoever can edit the config (the config repository or the admin API). Set `probes.allow_hosts` on agents in sensitive networks. Loopback and the agent host's own addresses are refused by default, so a probe cannot reach a local Docker API or Redis.

**Results and history.** Each location's results are stored under the check. A non-up result's message starts with `[<host>] ` and its detail names the `location`. Since 0.9.1 an up result's detail holds only its `location` (no message or steps; before 0.9.1 up results had none), so a new leader can rebuild each location's [intermittent](#intermittent-failures) window. The Locations table and **Latest run per location** show each location's latest state. The history bars show the worst result of any location, and uptime counts every location's results, unknown included, so one failing location out of three shows as about a third down. Per-location state lives in the leader's memory: a restart or failover rebuilds the debounce state from the next results, and the intermittent window from the stored results.

**Operating notes.**
- Retire dead agents: silent and too-old agents still count toward the number of locations, and the check page warns `quorum <q> cannot be reached: only <k> of <n> locations are reporting`.
- For a single internal target checked from one agent, set `quorum: 1`.
- Narrow broad selectors: every check with the same selector uses the same first 10 agents by host. The hub logs `agent runs many probes` when an agent is a location of more than 100 checks.

**Test now** on a `run_from` check queues a Run now on each agent location and runs the central location (when `central: true`) inline; the results arrive per location ([Test now and Run now](#test-now-and-run-now)).

**Version.** Central (every node) and the probing agents must run 0.5.0 or newer; see [Upgrading to 0.5](#upgrading-to-05). An older matching agent receives nothing new and is shown as an unknown location: `agent <host> runs <v>; run_from needs 0.5.0`.

### Test now and Run now

A check's page in the web UI has one button to try the check at once.

**Test now (outside checks).** Central runs the check once, for at most 30s, and shows the result with its steps. The result is not stored and does not count toward thresholds. It is audited as `check.test`.

**Run now (agent checks of type pm2, java, node, systemd, disk, agent-tcp and agent-http).** The button reads **Run now on `<host>`**:
- Central asks the check's agent to run it at once, on that host. The request goes out with the agent's next push response (within `push_interval`); the agent runs the check and pushes again at once, without waiting for `push_interval`.
- The page shows `Queued; waiting for <host> (usually under <n>s)`, where n = 2 × `push_interval` + the check's timeout, then the result.
- The page shows the first result stored after the click, labeled **First result since Run now**. A scheduled run that started after the click can land first (in the same push), and is then the one shown; the Run now result follows seconds later and appears on reload.
- The result is an ordinary result: it is stored, counts toward the fail and recovery thresholds, and can open or resolve an incident like any other. So with `recovery_threshold` above 1, one Up result does not yet resolve an incident; reload the page to see the check's status.
- pm2, java, node and disk checks first refresh the agent's view of processes and mounts, so the result reflects the host at the click. systemd, agent-tcp and agent-http checks read live state anyway.
- Requests for the same check are merged, a check that is already running is not run twice, a request waits at most 2 minutes for its agent, and an agent pushes early at most about once a second.
- It is audited as `check.run_now`, with the user, the check, the host and the agent id.

**run_from checks** ([Running outside checks from agents](#running-outside-checks-from-agents-run_from)). The button reads **Test now** and runs the check from every location: central queues a Run now on each agent location (the same request, rules and refusals as above; an agent older than 0.5.0 is refused with `agent <host> runs <v>; run_from needs 0.5.0`) and, with `central: true`, runs the central location inline (shown, not stored). The page lists each location as queued or refused; the agents' results arrive per location, are stored and count like scheduled results, and show in the Locations table and **Latest run per location**. It is audited as `check.run_now` with the queued and refused locations. When no location could run, the answer is 409 with the reasons. A check being drafted with `run_from` cannot be tested from the editor (409): save it, then use Test now on its page.

**When it says no** (409, shown on the page):
- the heartbeat check (`<host>:agent`, updated by every push);
- Uptight's internal checks;
- a silent agent (`agent <host> is silent (last seen …); it cannot run checks now`);
- a revoked or retired agent (`agent <host> is revoked; it cannot run checks now`, or `… is retired …`);
- an agent older than 0.3.8 (`agent <host> runs <v>; Run now needs 0.3.8 or newer`).

**When no result comes.** After n + 30s the page says `No result yet from <host>. Its agent may be busy or older than 0.3.8; the next scheduled result will appear on this page.` The page then keeps checking every 10s for up to 10 minutes and shows that result when it comes. This happens when:
- central restarted or, in a cluster, the leader changed, because requests are kept in the leader's memory only;
- the check was already running when the request arrived;
- the agent is backing off after failed pushes;
- the agent is still sending results it buffered while central was unreachable (Run now results queue behind them).

**HA.** Followers [forward](#high-availability) `/api/` and `/agent/v1/` to the leader, so a Run now sent through any node and the agent's pushes through any node both reach the leader, which holds the request in its memory. A failover drops the queued requests: a node that stops leading clears its queue, and the new leader starts with an empty one, so the page then says no result yet (above) and the next scheduled result appears.

**Upgrade order.** Upgrade central and the agents to this release; both are needed for Run now. uptight-web (its own package, possibly on another host) can go before or after central:
- an older central answers the new button with its old 409 (`agent checks run on their agent…`), shown on the page;
- an older uptight-web shows no Run now button;
- agents older than 0.3.8 are refused by their reported version, so central never sends a request they would ignore; agents can be upgraded before or after central.

## Secrets

Write `${secret:name}` anywhere in checks and channels. A secret is resolved from the environment variable `UPTIGHT_SECRET_<NAME>` (name uppercased, every character outside `[A-Z0-9]` replaced by `_`), then from the YAML map in `secrets_file`. Secrets are never stored in the database (`checks.spec` holds the un-interpolated check), and known secret values are replaced with `[redacted]` in stored, logged and sent text, including sender error messages. See `deploy/secrets.example.yaml`. A literal (not `${secret:…}`) `basic_auth.password` is stored as written; it is still scrubbed and redacted in views.

## Alert rules

Channels (`slack`, `email`, `pushover`, `ntfy`, `webhook`) and `alert_rules` are defined in the config directory, see `examples/config/alerting.yaml`.

```yaml
alert_rules:
  - name: default
    match: {}                              # matches every check
    channels: [slack-alerts]
  - name: prod-critical
    match: { env: prod, severity: critical }
    channels: [email-ops, slack-alerts-prod, pushover-oncall]
  - name: staging-quiet
    match: { env: staging }
    channels: [slack-staging]
    replace: true                          # replaces channels from other matching rules
  - name: dev-silence
    match: { env: dev }
    channels: []                           # empty channels with replace: true silences alerts
    replace: true
```

A check's channels are the union of all matching rules plus its `extra_channels`, unless a matching rule sets `replace: true`. Leaving `channels` empty (`[]`) alongside `replace: true` creates a silence rule (cannot set `escalation:`, and `internal` checks such as `uptight-config` cannot be silenced). Open incidents follow live alert rules: reloading rules updates channels, reminder intervals, escalation chains, mute releases, and resolves for incidents that are already open. `match` keys: `env`, `severity`, `type`, `check`, `tags`, `level` (`warning` or `down`). Every key lists exact values (only `check` takes globs) and there is no wildcard: leave a key out to match everything, as in `match: { env: prod }` for every type. A value that can never match, such as `type: [any]`, `severity: [high]` or `level: [critical]`, is reported as a validation warning; the same applies to `type` and `severity` in `defaults.overrides`, `defaults.by_type` keys and `services` `members.match`. `type: internal` (the `uptight-config` check) also draws a warning in alert rules and defaults, since that check is routed only by rules with an empty `match` and takes no defaults; it is a valid service member. `remind_every` sets the reminder interval. Pushover and ntfy priority follow severity. Warning and down results route separately.

**Resource checks read CRITICAL.** Disk, cpu, memory and io checks name their down level CRITICAL in alert titles and the UI; route and escalate them with `level: [down]` as before (`level: [critical]` matches nothing and draws a validation warning that says so). Webhook `level` stays `down`; `level_label` is `critical`. CRITICAL is the level, not the severity: the `[env/severity]` tail is unchanged, so a disk with severity warning reads `CRITICAL: … [prod/warning]` and Pushover sends it at normal priority. Route full disks with `level: [down]`; `severity: [critical]` selects checks by their configured severity, not by this word.

**Text from monitored systems.** Check names, messages, response excerpts and container health output come from systems Uptight does not control, so (0.10.0):

- Slack alerts escape `<`, `>` and `&` in every title and message, so that text cannot @-mention a channel or a user, or show a disguised link. Formatting characters such as `*` and backticks still format.
- Pushover alerts are sent as plain text, not HTML (unchanged), so that text shows literally.
- ntfy alerts are sent as plain text (Markdown stays off), JSON-encoded, so that text shows literally and cannot add a header.
- Webhook payloads carry the text exactly as received, JSON-encoded, with `<`, `>` and `&` written as `\u003c`, `\u003e` and `\u0026`. If your receiver renders `message`, `check` or `group.members[].check` as HTML or chat markup, escape them there.

### Email

An `email` channel takes `smtp_host` (required), `smtp_port`, `username`, `password`, `from` (required), `to` (required, one address or a list), `starttls` and `tls`. `starttls` (default `true`) upgrades a plain connection with STARTTLS and fails if the server does not offer it. `tls` connects with TLS from the first byte (SMTPS); it defaults to `true` when `smtp_port` is 465. `smtp_port` defaults to 465 when `tls` is true, else 587. `tls` and `starttls` cannot both be `true`. Login (`username` and `password`) is sent only when `username` is set and the connection is encrypted (or to localhost). Write the password as `${secret:smtp_password}`, never as a literal.

```yaml
channels:
  - name: email-587                        # submission port, STARTTLS, login
    type: email
    smtp_host: smtp.example.com
    smtp_port: 587
    username: uptight@example.com
    password: ${secret:smtp_password}
    from: uptight@example.com
    to: [ops@example.com]
  - name: email-465                        # TLS from the start, login
    type: email
    smtp_host: smtp.example.com
    smtp_port: 465
    tls: true
    username: uptight@example.com
    password: ${secret:smtp_password}
    from: uptight@example.com
    to: [ops@example.com]
  - name: email-relay                      # internal relay on port 25, no login
    type: email
    smtp_host: relay.internal
    smtp_port: 25
    starttls: false
    from: uptight@example.com
    to: [ops@example.com]
```

### ntfy

An `ntfy` channel publishes to an [ntfy](https://ntfy.sh) topic, so alerts reach phones through the ntfy app (Android, iOS) or the browser. It is free in every edition. It takes `server` (default `https://ntfy.sh`; your own server works too), `topic` (required: 1 to 64 letters, digits, `-` or `_`), an optional login, either `token` (an access token, sent as `Bearer`) or `username` and `password`, and an optional `priority` (1 min to 5 urgent) that replaces the priority below for every alert except deploy-window notices. Write the token, the password and, on a public server, the topic as `${secret:name}`: on ntfy.sh anyone who knows a topic can read it. A literal token or password draws a validation warning, and the config views show a literal topic as `[redacted]`. A channel made in the web UI must use `${secret:name}` for the topic, the token and the password, so it can be edited later.

```yaml
channels:
  - name: ntfy-oncall                      # ntfy.sh, an unguessable topic kept in a secret
    type: ntfy
    topic: ${secret:ntfy_topic}
  - name: ntfy-selfhosted                  # your own server, access-controlled topic
    type: ntfy
    server: https://ntfy.example.com
    topic: uptight-prod
    token: ${secret:ntfy_token}
```

| Alert | Priority | Tag |
|---|---|---|
| down, severity critical (opened, escalated, reminder, escalation step, storm) | 5 urgent | 🚨 `rotating_light` |
| down, other severities | 4 high | 🚨 `rotating_light` |
| warning | 3 default | ⚠️ `warning` |
| flapping | by level, as above | 🔁 `repeat` |
| resolved, stable at UP | 2 low | ✅ `white_check_mark` |
| stable at DOWN or warning | by level, as above | by level, as above |
| deploy window and maintenance notices | 2 low, whatever `priority` says | 🔧 `wrench` |
| Send test | 3 default | 🔔 `bell` |

The title and message are the same as Pushover's; the message is cut to ntfy's 4096-byte limit (the response excerpt goes first, then group member lines). With `public_url` set in server.yaml, tapping the notification opens the incident's page in uptight-web, where it can be acknowledged; a storm opens the incidents page and a deploy notice the maintenance tab. Without `public_url` there is no tap link. ntfy's JSON API is used (a POST to the server's root URL), so a server behind a proxy must pass `/` through.

### Storm grouping and flapping

The thresholds are fixed constants (not configurable): `noise.StormThreshold = 10`, `noise.StormWindow = 2m`, `noise.StormSettle = 30s`, `eval.FlapChanges = 4`, `eval.FlapWindow = 30m`, `eval.FlapQuiet = 30m`.

**Storms.** When 10 incidents of one check type that share a tag value open within 2 minutes, they form one storm group, and one grouped alert is sent 30s later (the settle delay), listing every member that has joined by then:

```
STORM: 23 agent checks DOWN in dc=east
- web-1:agent [prod/critical] DOWN since 14:02 UTC
- …
+3 more
```

How the storm key is chosen: the tags `agent` and `host` are never the key, and `env` is the key only when no other tag reaches the threshold. Otherwise, the tag shared by the most incidents wins, and a tie goes to the alphabetically first tag. The first nine members were already sent individually. Later incidents of the same type and tag value join the group while new ones keep arriving within 2 minutes of the last. Members stay quiet until the group ends: their level changes (warning to down) are held and their resolves send nothing. When the last member resolves, one alert is sent: `RESOLVED after 14m: storm of 23 agent checks, dc=east`. The grouped alert is sent once per channel, so members that join after it are not announced again. A joiner whose rules add a channel the group did not have gets a grouped alert on that channel. Groups have no reminders, and acks stay per incident (but acknowledging any member stops the storm's escalation, see [Escalation and on-call](#escalation-and-on-call)). Webhook payloads carry `group` with each member's `incident_id` and `level_label`, so a bridge that tracks incidents by id can close the members a group alert covers. A muted incident never joins or forms a storm while it is muted, but when a mute or maintenance window ends, the held opens it releases count as opens at that moment: 15 agent checks of one dc still down when a window on that dc ends send the first nine individually and one grouped alert for the rest, not 15 pages. A storm's grouped alert reports the level at the time it was sent; if members later escalate (for example from WARNING to DOWN) or worse joiners arrive, no new grouped alert is sent, so check the incidents page for a storm's current state. On each channel, a group's alerts are never sent before its members' earlier alerts (and the other way round), even while one of them is being retried.

**Flapping.** A check with more than 4 confirmed state changes within 30 minutes is flapping. One `FLAPPING: <check> [<env>/<severity>]` alert is sent, then nothing for that check (its opens are held and its resolves send nothing) until it has gone 30 minutes without a change. Then one `STABLE (UP|WARNING|DOWN|CRITICAL): <check> [<env>/<severity>]` alert reports its current state, and an incident that is still open goes on as a normal incident. A check that starts flapping while muted (or in a maintenance window) sends nothing then; its `FLAPPING` alert goes out once the mute is over, at the first new open or level change, or at the next sweep if the check is still down. If it was quiet again before then, nothing is sent. A `STABLE (UP)` for a flap that was announced is sent even while the check is muted, as resolves are. The UI shows a `flapping` badge on the check and notes it on the incident page; `/api/v1/checks` has `flapping: true` and `/api/v1/summary` counts flapping checks.

### Alert grouping by service

Set `group_alerts: true` on a service under `services:` (`examples/config/agents.yaml`) to roll its failing checks into one incident alert stream instead of one alert per check:

```yaml
services:
  - name: dsa
    display: DSA
    group_alerts: true
    members:
      checks: [dsa-api, dsa-db, dsa-web]
```

- **Initial and updated alerts.** When unmuted status incidents open (or release from a mute), Uptight sends one grouped alert using the service's `display` name and rolled-up state (`down` or `degraded`, honoring `min_up` and `critical_members`), such as `DSA DOWN: 3 of 3 checks failing` or `DSA DEGRADED: 1 of 3 checks failing`, listing failing members underneath. Openings in the same dispatch sweep or mute release coalesce into that single alert; subsequent check failures, partial recoveries, or level changes send an update with the current failing count and members.
- **One resolve at the end.** Individual member recoveries update the service alert (unless silenced), and only clearing the last open member sends one `RESOLVED after <dur>: DSA (3 checks)`.
- **Escalations, flapping, and precedence.** An active service alert group escalates once as a group and stops when any member is acknowledged; reminders are not sent for grouped members. Flapping checks still stay inside their flapping group; unmuted status failures in a `group_alerts: true` service preempt `storm` grouping. If a static check belongs to more than one `group_alerts: true` service, validation warns and groups under the alphabetically first service name.

### Intermittent failures

**What it catches.** A check that fails some of its runs but never `fail_threshold` of them in a row. `fail_threshold` needs non-up results **in a row**, so such a check never alerts and only shows up in the history. The case that prompted it: an http-flow check whose step 3 returned 502 on every other run (a proxy dechunking HTTP/1.1 for an HTTP/1.0 backend); with `fail_threshold: 4` it never confirmed down.

**What counts.** Only `down` results fail a run (an error, a timeout, a wrong status, a failed assertion or flow step). Degraded (slow) runs, certificate warnings and unknown results do not fail it, and count as clean: they already have their own handling (`max_ms`, `cert_warn_days`, `no data:`).

**Rule.** Uptight opens one WARNING incident when `failures` of the check's last `of` runs failed (default 3 of 10). It does that only while the check is confirmed up (or has never confirmed a status), has no other incident, is not flapping, and is not in the middle of a run of failures still on its way to `fail_threshold`. So a hard outage pages once, as DOWN, never as INTERMITTENT first. In the every-other-run case this moves the open to the next passing run. Only the leader evaluates.

```
INTERMITTENT: designsense [prod] 5 of the last 10 runs failed (step 3 checkout: status 502, expected 200)
```

The parenthesis holds the newest failed run's message (at most 200 characters). Fewer runs than `of` since the window started give a smaller second number (`3 of the last 5 runs failed`). A run_from check is counted per location, as `fail_threshold` is, and opens when at least `quorum` reporting locations are tripped: `… failed at 2 of 3 locations (eu-1: status 502, expected 200)`. Alert titles read `INTERMITTENT: <check> [<env>/<severity>]`, reminders `STILL INTERMITTENT (<dur>): …`, and the resolve `RESOLVED after <dur>: …` with an `INTERMITTENT: … cleared: the last 10 runs passed` body.

**Default: on for `http-flow` only.** A plain up/down check that fails now and then is usually the network or a restart, and alerting on every such check would be spam. A multi-step flow failing one run in three almost always means something is wrong (a bad backend behind a load balancer, a proxy bug, a race in the application). Any type can opt in and any check can opt out.

**Config.** `intermittent: {enabled: true|false, failures: 3, of: 10}` is accepted in `defaults`, `defaults.by_type.<type>`, `defaults.overrides[]`, on a check and on an `agent_checks` entry, with the usual precedence: built-in < `defaults` < `by_type` < each matching override in order < the check. The merge is field by field, and an omitted `enabled` inherits, so `by_type: {http: {intermittent: {failures: 4}}}` changes the count for checks that opted in without turning http on. `uptight validate` requires `of` between 4 and 50 and `failures` between 2 and `of - 1` (also for the effective pair of every check after all levels); unknown keys are errors. Editing `intermittent` never restarts a check.

```yaml
defaults:
  by_type:
    http: { intermittent: { enabled: true } }     # opt plain http checks in
  overrides:
    - match: { env: [prod] }
      intermittent: { failures: 2 }               # stricter in prod: 2 of 10
checks:
  - name: checkout-flow
    type: http-flow
    intermittent: { enabled: false }              # opt one flow out
    # …
```

**Resolve.** After `of` clean runs in a row (10 by default), with a normal `resolved` alert. Turning detection off for the check (`enabled: false`) resolves an open one at its next result (`… cleared: intermittent detection is off for this check`).

**Cycling.** A check that fails a steady 10–30% of its runs can open and resolve again and again: at 20% and a 1-minute interval, `TestIntermittentCycleRate` measures about 18 open/resolve cycles a day. Tune it with `of: 20` (a resolve needs 20 clean runs in a row), a higher `failures`, or opt the check out.

**Interaction with `fail_threshold`.** Failures still building toward `fail_threshold` never open it (see Rule). When the check confirms down or warning, the intermittent incident is ended quietly (`… superseded by a down incident`) and the normal incident opens as usual; its alert says `Replaces INTERMITTENT incident #<id>.` and its webhook carries `supersedes: <id>`. If that normal alert is held (muted, part of a storm, flapping), the intermittent incident sends its normal `resolved` instead, so no INTERMITTENT alert is left without a close. After the normal incident recovers, only runs since the recovery count: old failures never reopen it.

**Interaction with flapping.** Flapping covers confirmed changes; this covers failures that never confirm. A flapping check gets no intermittent incident, and flap detection is unchanged.

**Routing.** The level is `warning`, so `level: [down]` rules and escalations that only take `[down]` skip it. Mutes, maintenance windows, storms, reminders, escalation and ack apply as for any incident.

**API and webhooks.** Webhook payloads carry `intermittent: true` (and `supersedes` on the normal incident that replaced one). `/api/v1/incidents` has `kind: intermittent` (otherwise `status`). Check rows (`/api/v1/checks`, the dashboard, `/api/v1/summary`) show the check as `warning` with `intermittent: true` and the incident's message; `GET /api/v1/checks/{name}` adds `intermittent` (failures, runs, `of`, the newest failure and the incident) and `settings.intermittent`. uptight-web shows a banner on the check page and an INTERMITTENT badge on incidents. Services and status pages keep the confirmed status: an intermittent warning is an internal signal, not a public outage.

**HA.** The window is rebuilt from stored results on a new leader, for plain and run_from checks (per location, with the check's quorum), so a failover counts the same runs. A run_from location that leaves the location set and comes back in the same term keeps its window. A check that never confirmed a status is counted from at most the last `2 × of` intervals. A window that is not full yet never counts as clean, so a failover can delay a resolve but never resolve early. A run_from incident resolves only when at least `quorum` reporting locations are clean, so locations going silent never clear it.

### Escalation and on-call

> **Team plan.** Escalation chains and on-call rotations run in the Pro build with a Team, Business or Enterprise license. In the Community edition the config loads with a warning, rules still notify their own channels (at open, in reminders and at resolve), and nothing is escalated: name the on-call person's channel in the rule's `channels` instead. The On-call page, the incident page and Settings → Who gets told say "not running"; creating an override answers 403 (`needs: escalations`), and deleting one still works. When a license lapses with chains running, steps already queued still send, acknowledging and resolving still stop chains, and a renewed license resumes them one step at a time.

An alert rule can name an escalation: when nobody acknowledges the incident in time, Uptight pages the next person. Escalations and on-call rotations live in the config directory (see `examples/config/alerting.yaml`), or are created in the UI under Settings like channels and rules.

```yaml
alert_rules:
  - name: prod-critical
    match: { env: prod, severity: critical }
    channels: [slack-prod]                 # notified at open, as always
    escalation: prod-critical

escalations:
  - name: prod-critical
    levels: [down]                         # default; [warning, down] to include warnings
    steps:
      - after: 0m
        notify: [slack-prod, oncall:sre-primary]
      - after: 15m
        notify: [oncall:sre-secondary]
      - after: 30m
        notify: [email-managers]
    repeat_last_every: 30m                 # optional: re-send the last step until ack or resolve

oncall:
  - name: sre-primary
    timezone: America/Los_Angeles
    every: 1w                              # 1d or 1w (default 1w)
    handoff: { day: monday, at: "10:00" }  # day is ignored for 1d
    start: 2026-11-16                      # rotation[0]'s first shift starts on this date
    rotation: [pushover-alice, pushover-bob, pushover-carol]
  - name: sre-secondary
    timezone: America/Los_Angeles
    every: 1w
    handoff: { day: monday, at: "10:00" }
    start: 2026-11-16
    rotation: [pushover-bob, pushover-carol, pushover-alice]
```

With this config, a prod critical check that goes down:

- notifies `slack-prod` at once (the rule's `channels`, exactly as without an escalation);
- pages whoever is on call in `sre-primary` at 0m. A step at `after: 0m` skips channels the open already reached, so `slack-prod` is not notified twice;
- pages whoever is on call in `sre-secondary` after 15m if nobody has acknowledged;
- emails `email-managers` after 30m, and again every 30m (`repeat_last_every`, at least `1m`) until someone acknowledges or the incident resolves.

Steps are **additional** notifications: they never replace the rule's channels. A notify entry is a channel name or `oncall:<rotation>`. `oncall:` is resolved when each step is sent, not when the incident opens, so a handoff or override in the middle of an incident pages the person on call at that moment. `after` offsets count from when the incident first reached the escalation's `levels`. `levels` is a threshold: a chain runs while the incident is at or above its lowest level, so a `[warning, down]` chain keeps running when warning becomes down, and a `[down]` chain of an incident that opened at warning starts when it reaches down. When several matching rules name escalations, each chain runs, and two chains that send to one channel in the same sweep send once. A matching rule with `replace: true` drops the other rules' escalations as it drops their channels.

**The ack rule.** Acknowledging the incident in the UI or with `POST /api/v1/incidents/<id>/ack` stops every chain of the incident for good (repeats included) and cancels its escalation messages that are still queued. Resolving stops the chains too. The "resolved" message goes to every channel the incident reached, escalation and on-call channels included (the concrete channel that was paged, not `oncall:…`). A channel whose escalation message was canceled before it went out gets no "resolved"; one whose message was already being sent when the incident was acknowledged or resolved may have been paged, so it gets the "resolved" (its timeline entry says "may have been sent"). An incident acknowledged at warning never starts its `[down]` chain later.

**Mutes and maintenance.** Nothing is sent while the check is muted or in a maintenance window. When the hold ends, the chain's clock restarts at that moment from the first unsent step: the next step is due one step-gap later (the time between its `after` and the previous step's), so nobody is paged before they have had that gap to acknowledge, and there is no burst of missed steps. A dip below the chain's `levels` pauses it and keeps the remaining time; going back up resumes it without re-sending done steps.

**The storm rule.** A storm is escalated once, as a group: one message per channel per step, never one per member. The group's first step goes out with the storm's grouped alert (30s after the storm forms) at the earliest, and links to the incidents page. Acknowledging any member after the storm formed stops the storm's escalation (an ack from before the storm does not). A member's own chain is paused while it is in a storm. Flapping incidents are not escalated until they are stable, and a flapping group's `STABLE` alert reaches the incident's escalation channels. To give a storm the chance to form first, the first escalation step of a tagged check waits 30s after the open (the rule's `channels` still get the open at once).

- **Exception:** members that opened more than 30s before the storm formed may already have been paged individually (at most the first few of a slow burst); the storm then continues from the next step.
- Only incidents grouped into a storm are escalated once. Incidents that open more slowly than 10 in 2 minutes, and checks without tags, escalate one by one, so tag your checks (`dc`, `role`) so storms can form.

**Rotations.** `every` is `1d` or `1w` (default `1w`). Shifts change at `handoff.at` (HH:MM, default `09:00`) in `timezone` (default `UTC`), on `handoff.day` for `1w` (`monday`..`sunday` or `mon`..`sun`, default `monday`; ignored for `1d`). Handoffs follow daylight saving time: they stay at local wall-clock time, so a shift that spans a DST change is an hour shorter or longer. `start` (required) is the date `rotation[0]`'s first shift starts, at `handoff.at`; for `1w` it must fall on `handoff.day`. Members take turns in `rotation` order, which repeats. Before `start` the rotation runs backwards, so someone is always on call. Every `rotation` entry is a channel name, typically one Pushover or email channel per person.

**Overrides.** "Bob covers Friday": add an override on the On-call page, or with `POST /api/v1/oncall/<name>/overrides` and `{"channel": "pushover-bob", "starts_at": "…", "ends_at": "…", "reason": "…"}`, and delete it with `DELETE /api/v1/oncall/<name>/overrides/<id>`. Times are RFC 3339, or local `YYYY-MM-DDTHH:MM` read in the rotation's timezone. The channel can be any configured channel, not only a rotation member. An override must end in the future and span at most 90 days. When overrides overlap, the latest-created one wins. Creating and deleting overrides is audited with the user. `GET /api/v1/oncall` lists each rotation's current channel and until when, the shifts of the next 4 weeks and the active and upcoming overrides; `GET /api/v1/escalations` lists the escalations and `GET /api/v1/incidents/<id>/escalation` one incident's chains.

**Messages.** An escalation step is sent as the new event `escalation` (webhook payloads carry `escalation` with `name`, `step`, `steps` and `unacked_ms`), titled for example:

```
ESCALATION (step 2, not acknowledged after 15m): DOWN: api [prod/critical]
ESCALATION (step 3 again, not acknowledged after 1h30m): STORM: 12 http checks DOWN in dc=ams
```

Its body starts with `Escalation prod-critical, step 2 of 3.`, followed by the open (or storm) message. Its link opens the incident page, where the **Acknowledge** button is. Pushover priority follows severity as for every alert. The incident page shows the escalation timeline: the steps sent with their time and channels, the next step due, or why the chain stopped ("acknowledged by X"). The MCP tools `who_is_on_call` and `incident_escalation` answer the same questions.

**Edge cases.** Rules or escalations edited during an incident do not change the incident's escalation names: they are fixed at open and added to at a level change (like its channels). Edited steps apply by step number at the next sweep. Renaming or removing an escalation stops its running chains (`removed`). The leader advances chains every 10s, so a step can be sent up to 10s after it is due; a leader change neither loses nor repeats a step, and steps that came due while no node led go out in order, one per sweep.

### Daily digest

Once a day, at a set time and IANA time zone, central can send one summary listing every incident still open at `down` (including incidents held in a storm, flapping, muted, silenced by a rule or never acknowledged) along with open data source errors and pending config fetch/reload errors. It is off until configured in one file of the config directory:

```yaml
daily_digest:
  enabled: true                  # optional (default true when daily_digest is present); false turns it off
  at: "09:00"                    # required 24h HH:MM in timezone
  timezone: America/Los_Angeles  # optional IANA time zone (default UTC; "Local" is rejected)
  channels: [slack-alerts, email-ops]
```

If nothing is open at `down` and no source or config error is open at that time, nothing is sent, and the local calendar date is still recorded (`daily_digests`, **migration 00021**) so a failover, restart or later outage on the same day never re-sends that slot. A missed slot still fires within 1 hour after the scheduled time; configuring a time more than an hour earlier waits until the next day. `GET /api/v1/alerting` and **Settings → Alerting** show the schedule, next run and latest digest run, and channels named in an enabled `daily_digest` count as used. Webhook payloads deliver structured `event: "digest"` JSON under `digest`, while Slack, email, Pushover and ntfy render a compact summary (at normal priority by default, linking `/incidents` when `public_url` is set). Commit `daily_digest:` only after every central node in an HA cluster runs a version with migration 00021.

### Uptight's own alerts

The synthetic check `uptight-config` (type `internal`, env `uptight`, severity `critical`, thresholds 1/1) reports config load failures: a bad config pushed to git is rejected, the previous config stays active and an alert is sent. Its alerts go to the channels of all rules with an empty `match`. If there are none, they go to every configured channel. A rejected config alerts at once, but a failure to fetch the config (for example an unreachable git host) alerts only after 3 consecutive failed fetches, counting a failed fetch at startup.

### Dead-man's switch

Uptight cannot alert about itself being down, so the leader sends a heartbeat to an outside service (Healthchecks.io, Dead Man's Snitch, Cronitor, …), which alerts when heartbeats stop:

```yaml
deadman:
  url: https://hc-ping.com/<uuid>   # empty = off (override: UPTIGHT_DEADMAN_URL)
  method: GET                       # GET (default), HEAD or POST
  interval: 1m                      # default 1m, at least 10s
  timeout: 10s                      # default 10s, less than interval
```

Only the leader pings, at once when it takes over and then every `interval`; a POST carries `{"node","epoch","version","at"}`. Any 2xx answer is success; redirects are not followed. A failed ping is only logged (WARN, then ERROR from the third failure in a row) and shown in `GET /api/v1/cluster` (`deadman`); it never opens a Uptight incident. The URL is treated as a secret: it is never logged (only `scheme://host`), never echoed in errors, and is redacted from sent and stored text. Prefer `UPTIGHT_DEADMAN_URL` in `/etc/uptight/env`.

## CLI

```sh
uptight validate [--secrets-file F] [--strict-secrets] <dir>
uptight test [--secrets-file F] [--ping-privileged] --config <dir> <check-name>
uptight test [--secrets-file F] [--ping-privileged] <file.yaml>
uptight server [-c /etc/uptight/server.yaml]
uptight users <command> [-c /etc/uptight/server.yaml]
uptight tokens <command> [-c /etc/uptight/server.yaml]
uptight auth init|reseal [-c /etc/uptight/server.yaml]
uptight version
```

`validate` checks a config directory and prints warnings and errors to stderr; with `--strict-secrets` an unresolvable secret is an error. `test` runs one check (or every check in one file) once and prints the result with per-step status and timing. Exit codes: 0 up, 1 warning, 2 down, 3 config or usage error. `users`, `tokens` and `auth` manage users, tokens and relay tokens; see [Users and roles](#from-the-command-line). `server` exits 78 when server.yaml (or its `secrets_file`) cannot be loaded or is invalid, and 1 on other failures such as an unreachable database.

## Agent

`uptight-agent` runs on each host. It finds the host's long-running services, runs the checks central assigns to it and pushes the results to central over HTTPS. Central turns them into incidents like any other check.

### Platforms

| Platform | Builds | Runs as | Config and state |
|---|---|---|---|
| Linux | amd64, arm64, arm (ARMv7), 386 | systemd (`uptight-agent.service`, the deb) | `/etc/uptight/agent.yaml`, `/var/lib/uptight-agent` |
| macOS | arm64 (Apple silicon), amd64 | launchd daemon (`deploy/macos/com.uptight.agent.plist`) | `/Library/Application Support/Uptight/agent.yaml`, `…/Uptight/state` |
| Windows | amd64, arm64 | Windows service (`uptight-agent service install`, or `deploy/windows/install.ps1`) | `C:\ProgramData\Uptight\agent.yaml`, `…\Uptight\state` |
| FreeBSD | amd64, arm64 | rc.d under daemon(8) (`deploy/freebsd/uptight_agent`) | `/usr/local/etc/uptight/agent.yaml`, `/var/db/uptight-agent` |

`make build-agents` builds every one into `bin/agents/` with a `SHA256SUMS` file. On Linux the agent reads `/proc`, mountinfo, cgroups and systemd. Elsewhere it asks the OS (gopsutil) for the same measurements, so checks, thresholds and names are the same everywhere:

- CPU, memory and disk IO (on macOS, disk busy time is approximated from read and write time, capped at 100%).
- Disks: APFS and HFS, NTFS, ReFS and exFAT, UFS and ZFS. On macOS, `/System/Volumes/Data` is watched instead of the sealed `/` snapshot; Windows drives are `C:\` (checks `<host>:disk:c`) and report no inodes.
- Java and Node process discovery, facts (`os` is `macos`, `windows` or `freebsd`), and a stable agent id from the IOPlatformUUID, the MachineGuid or `kern.hostuuid`.

Linux only: systemd units, pm2 apps (they need another process's environment), cgroup limits and pressure, package reports and [Docker containers](#containers) (0.10.0). [Automatic upgrades](#agent-upgrades) work everywhere: a deb install upgrades through apt; macOS, Windows, FreeBSD and Linux binary installs replace their own binary with a [signed release](#signed-self-update) (0.10.0, agents built with a release key). The website's docs (`site/docs/`) have an install page per platform and a troubleshooting guide.

### Install

1. On central, pick an enrollment token from `server.yaml` (`agents.enrollment_tokens`). The package created one named `default`; add more as needed. Tags on a token (for example `env: prod`) apply to every agent enrolled with it.
2. On the host, the one-line installer does steps 2 and 3 (Linux, macOS, FreeBSD; `install-agent.ps1` on Windows):

   ```sh
   curl -fsSL https://uptight.io/install-agent.sh | sudo sh -s -- --central https://uptight.example.com --token-file /root/enroll.token
   ```

   On Ubuntu and Debian it adds the apt.uptight.io source with its key (embedded in the script), writes agent.yaml (0600) *before* installing `uptight-agent=<version>-0uptight1`, so the postinst keeps it, and restarts the agent. Elsewhere it downloads `uptight-agent-<version>-<os>-<arch>` from downloads.uptight.io, refuses it unless its SHA-256 equals the one embedded in the script (filled in at site deploy from the release's GPG-signed `SHA256SUMS`), and installs it with the systemd unit, the launchd plist or the rc.d script. `--version` installs another release; the binary method then checks its Ed25519 `.sig` against the embedded release keys with `openssl pkeyutl -rawin` (OpenSSL 3; `--skip-signature` otherwise). Other options: `--tags k=v,…`, `--ca-file`, `--insecure-http`, `--method apt|binary`, `--upgrade-url`, `--dry-run`, `--force` (replace an existing agent.yaml; it is never replaced otherwise, so re-running upgrades) and `--uninstall`. The canonical scripts are `deploy/install/install-agent.sh` and `.ps1`; `scripts/check-installer.sh` tests them in Ubuntu, Debian, Rocky and Alpine containers, including refusing a tampered binary or signature.

   By hand: `apt install uptight-agent` (from [the apt repository](#packages-and-deployment)). It creates `/etc/uptight/agent.yaml` (root, mode 0600) with every key described, `central_url` and `enrollment_token` as placeholders. Set `central_url` and `enrollment_token`, or set `UPTIGHT_ENROLLMENT_TOKEN` in `/etc/uptight/agent.env` (a plain-http central such as `http://uptight.qa.example.com` also needs `allow_insecure_http: true`). The package never replaces an existing agent.yaml or agent.env, so configuration management can put them in place before installing. Without the package, install the binary as `/usr/local/bin/uptight-agent` with `deploy/uptight-agent.service`, and `deploy/agent.example.yaml` as agent.yaml; a binary built by `make release-agents` then keeps itself up to date ([signed self-update](#signed-self-update)).
3. After changing agent.yaml, `systemctl restart uptight-agent`. With no token (and until any `ca_file` or `secrets_file` it names loads), the agent exits with status 78 and stays stopped; `journalctl -u uptight-agent` names the key. Once enrolled (`/var/lib/uptight-agent/agent.key` exists) it no longer needs the token.

On CI and build hosts, set `tags: { role: ci }` in agent.yaml and add the `ci-hosts-java` and `ci-hosts-node` ignore rules from `examples/config/agents.yaml` before the first deploy, so build processes are never auto-watched.

`deploy/ansible/uptight-agent.yml` is a minimal play doing the same. On Ubuntu and Debian (amd64, arm64, armhf) it installs the repository key from `dist/keys/`, the apt source, agent.yaml and then the package (only when missing, so central's rings keep control of upgrades; `-e uptight_agent_version=x.y.z` pins one). With `-e uptight_agent_from_apt=false` it copies a binary from `bin/` instead.

### Enrollment and identity

The agent id is derived from `/etc/machine-id` (a random id is saved in the state directory when it is missing, blank or systemd's `uninitialized` placeholder). On its first push the agent exchanges the enrollment token for its own key, saved as `/var/lib/uptight-agent/agent.key` (mode 0600); central stores only a hash of it. Central refuses to enroll an id that is already active (`409 agent already enrolled`), so nobody can take over an agent by knowing its id. `agent.key` also records the agent id it was issued to, and a key saved for another id is ignored (with a warning), so a copied state directory never makes a host push as another one.

Cloned machines and images:

- Do not bake `/var/lib/uptight-agent` into images, and truncate `/etc/machine-id` in image builds (`truncate -s 0 /etc/machine-id`) so each instance gets its own id at first boot.
- A clone that kept its `/etc/machine-id` but not the state directory gets `409 agent already enrolled`: give it a fresh machine id (`rm /etc/machine-id && systemd-machine-id-setup`).
- A clone that kept **both** the machine id and the state directory pushes as the same agent and is not detected by a 409. Central only logs a WARN `agent hostname changed` (with the old and new hostname and the remote address) when one agent's hostname changes; watch for it.

A re-imaged host that kept its machine id but lost its key also gets the 409. Reset the agent on central so the next enroll succeeds:

```sh
curl -X POST -H "Authorization: Bearer $TOKEN" https://uptight.example.com/api/v1/agents/<agent_id>/reset-key
```

`POST /api/v1/agents/<id>/revoke` blocks an agent (its pushes are refused and it does not re-enroll by itself) and `DELETE /api/v1/agents/<id>` retires it with its checks. `reset-key` reactivates either.

### What is discovered

- **pm2** apps, one item per app name (all instances together). `pm2 jlist` runs as the pm2 daemon's own user.
- **java** processes, named by jar (a trailing version is dropped: `billing-svc-2.3.1.jar` becomes `billing-svc.jar`) or main class, with the Java vendor and version they run on (see [Java vendor](#java-vendor)). On Windows the launcher is `java.exe` or `javaw.exe`.
- **node** processes not run by pm2, named by script path (`/releases/<x>/` becomes `/current/`).
- **systemd** service units.
- **disk**: local filesystems from `/proc/self/mountinfo`, one item per device, identified by mount point (see [Disk space](#disk-space)).
- **cpu, memory, io**: one item of each per agent (agents 0.6.0 and later), identified by the kind itself, measuring the box the agent runs on: a VM, bare metal or a container (see [CPU, memory and IO](#cpu-memory-and-io)).
- **container**: on Linux, each Docker compose service (its replicas grouped) or standalone container, and **container-runtime**: the Docker Engine (agents 0.10.0 and later; see [Containers](#containers)).

Java and node processes enter the inventory once they have run for 5 minutes (`long_running`), and never when they have a terminal or run anywhere below cron, anacron, atd, a CI runner (`gitlab-runner`, GitHub Actions `Runner.Worker`/`Runner.Listener`, `buildkite-agent`) or a Jenkins agent (`agent.jar`, `remoting.jar`). Gradle, Kotlin compile and Maven daemons are listed with state `ignored-builtin` and never watched. Discovery runs every 60s (`discovery_interval`); the process and pm2 view used by the checks is refreshed every 10s (`observe_interval`).

### Java vendor

Each java item says which Java build it runs on: a **vendor** (such as `Eclipse Temurin`, `Azul Zulu` or `Oracle JDK`), a **version** when known, and **vendor_source**, how the agent knows. When one jar or main class runs as several processes, the lowest pid speaks for all of them. Nothing is decided from the vendor; it is there so you can see, filter and count it (Inventory → **Java**, `GET /api/v1/java`).

1. **release**: the agent reads the JDK's `release` file, next to the `bin/` directory of the running `java` (or one level up for a JDK 8 `jre/bin/java`). `IMPLEMENTOR` names the vendor and `JAVA_VERSION` the version. On Linux the file is read through `/proc/<pid>/root`, so a JDK inside a container is read from the container's own filesystem. The agent reads at most 32 KiB, only a regular file, and refuses a path where the file or any directory on the way is a symlink; values must be printable ASCII and are cut to 64 bytes.
2. **path**: without a readable release file (or one with no `IMPLEMENTOR`, as in many JDK 8 builds), the vendor is guessed from where Java is installed. The version is then taken from the directory name (`jdk-17.0.9+9` gives `17.0.9+9`), and a release file's `JAVA_VERSION` still wins when there is one.

If neither tells, vendor and vendor_source are empty and the UI shows **Unknown**. The install-path rules, in order (a directory name matches a word when it contains it as a separate word, or the word followed by digits, such as `zulu17`; the directory right after `/home/` or `C:\Users\` is a user name and never counts):

| Path contains | Vendor |
|---|---|
| `graalvm` | GraalVM |
| `temurin`, `adoptium` (e.g. `C:\Program Files\Eclipse Adoptium\jdk-17…`, `/usr/lib/jvm/temurin-17-jdk-amd64`) | Eclipse Temurin |
| `adoptopenjdk` | AdoptOpenJDK |
| `zing`, `azul/prime` | Azul Platform Prime |
| `zulu`, `azul` | Azul Zulu |
| `corretto` | Amazon Corretto |
| `sapmachine` | SapMachine |
| `msopenjdk`, `microsoft` | Microsoft Build of OpenJDK |
| `liberica`, `bellsoft` | BellSoft Liberica |
| `semeru`, `openj9`, `ibm` | IBM Semeru |
| `dragonwell` / `kona` / `jbr`, `jetbrains` | Alibaba Dragonwell / Tencent Kona / JetBrains Runtime |
| `redhat` (e.g. `C:\Program Files\RedHat\java-17-openjdk…`) | Red Hat build of OpenJDK |
| `oracle`; `/usr/java/…` (Oracle's RPM); `C:\Program Files\Java\jdk…` or `jre…`; `/Library/Java/JavaVirtualMachines/jdk-17.jdk` or `jdk1.8.0_391.jdk` | Oracle JDK |
| `openjdk` under Homebrew (`/opt/homebrew/Cellar/openjdk@17/…`) | OpenJDK (Homebrew) |
| `openjdk` with an RPM release tag such as `el9` or `fc39` (`/usr/lib/jvm/java-17-openjdk-17.0.9.0.9-2.el9.x86_64`) | OpenJDK (RHEL/Fedora) |
| `/usr/lib/jvm/java-<N>-openjdk-<arch>` (`java-17-openjdk-amd64`) | OpenJDK (Debian/Ubuntu) |
| any other `openjdk` (including the container layout `/opt/java/openjdk`, which several vendors share) | OpenJDK |

The release file's `IMPLEMENTOR` maps the same way (`Eclipse Adoptium` is Eclipse Temurin, `Azul Systems, Inc.` is Azul Zulu, or Azul Platform Prime when `IMPLEMENTOR_VERSION` says Zing, `Amazon.com Inc.` is Amazon Corretto, `IBM Corporation` is IBM Semeru, `Red Hat, Inc.` is Red Hat build of OpenJDK, `Debian` and `Ubuntu` are OpenJDK (Debian/Ubuntu), and so on). Two names need the path's help: `Oracle Corporation` is used by both Oracle's JDK and Oracle's OpenJDK builds, so it reads **Oracle JDK** when `BUILD_TYPE` is `commercial` or the path looks like an Oracle JDK install, **GraalVM** when the file has `GRAALVM_VERSION`, and plain **Oracle** otherwise; `Private Build` (Ubuntu's builds) reads as the distribution's OpenJDK when the path says which, and **OpenJDK** otherwise. A path guess is a best effort: check a server by hand before you rely on it for licensing.

Agents 0.9.2 and older do not report the vendor, and centrals 0.9.2 and older ignore it, so either side can be upgraded first. An item without a vendor hashes as before; once an upgraded agent reports one, its inventory hash changes and it sends its inventory once.

### Agent facts

The agent reports facts about its host as tags, so you can filter, group and route by OS and platform without setting anything on the host:

| Tag | Source |
|---|---|
| `os`, `os_version`, `os_name` | `ID`, `VERSION_ID` and `PRETTY_NAME` of `/etc/os-release` (or `/usr/lib/os-release` when it is missing), for example `ubuntu`, `24.04`, `Ubuntu 24.04.1 LTS` |
| `kernel` | the kernel release from the `uname(2)` system call (not the `uname` command), for example `6.8.0-45-generic` |
| `arch` | the agent's architecture: `amd64` or `arm64` |
| `virt` | one of `ec2`, `kvm`, `vmware`, `hyperv`, `azure`, `xen`, `gce`, `container`, `physical` |
| `instance_type`, `availability_zone` | EC2 instance metadata (`instance-type`, `placement/availability-zone`), for example `t3.large`, `us-east-1b` |
| `ip`, `ips` | the server's primary private IPv4 and all its IPv4 addresses (comma-separated, sorted, at most 16), from `/proc/net/route` and the network interfaces, for example `10.20.30.106` and `10.20.30.106,192.168.50.10` |
| `ec2.local_ipv4`, `ec2.public_ipv4` | EC2 instance metadata (`local-ipv4`, `public-ipv4`); `ec2.public_ipv4` is absent on an instance with no public address |

How `virt` is decided, first match wins:

1. **Container markers:** `/.dockerenv`, `/run/.containerenv`, `/run/systemd/container`, or a `container=` entry in `/proc/1/environ` (only that entry is read; nothing else from that file is kept or logged). Any marker gives `container`, even on EC2.
2. **EC2:** the instance metadata lookup succeeded (`aws_metadata`), or DMI names Amazon EC2. Old Xen-based instances (`product_version` like `4.11.amazon`) are `ec2`, not `xen`.
3. **DMI:** `/sys/class/dmi/id/{sys_vendor,product_name,product_version,bios_vendor,board_vendor,chassis_asset_tag}`. VMware, QEMU/KVM (Proxmox's "Standard PC (Q35 + ICH9, 2009)" included), Xen and Google Compute Engine are recognized by their vendor strings. "Microsoft Corporation" "Virtual Machine" is `azure` when the chassis asset tag is Azure's (`7783-7084-3265-9085-8269-3286-77`), otherwise `hyperv`. Nutanix AHV, Alibaba Cloud, KubeVirt, Bochs and Oracle Cloud are KVM-based and give `kvm`.
4. **Physical:** at least one DMI file is readable and names no known hypervisor. So a hypervisor that is not listed here also shows as `physical`; VirtualBox, Parallels and bhyve, which are recognized but not in the list, get no `virt` tag.

A host where nothing can be decided (no readable DMI file, as on some arm64 boards or a locked-down sysfs, no container marker, no metadata) gets no `virt` tag rather than `physical`.

The agent runs no command for facts (no `lsb_release`, `systemd-detect-virt`, `hostnamectl`, `dmidecode`, `ip`, `ifconfig` or `hostname`); `ip` and `ips` come from `/proc/net/route` and the kernel's interface list (Go's `net` package, over netlink). A missing or unreadable file omits its tag. Values are cleaned to valid tag values: control characters become spaces, whitespace is collapsed and trimmed, and values are cut to 256 bytes. Facts are read at startup and again on every discovery pass, and go out with the tags on the next push.

**How `ip` is chosen.**

- The up IPv4 default route with the lowest metric (the lower interface index among equal metrics) whose interface is up, has a carrier and has an IPv4.
- On that interface, the address whose subnet holds the route's gateway, so a keepalived VIP or other secondary address is not picked.
- With no such route, the first address of an up interface, by interface index, skipping loopback and container bridges.
- Link-local (169.254/16) and loopback addresses are never reported.
- IPv6 is not reported.

**`ips` and container bridges.**

- Addresses on interfaces whose names start with `docker`, `br-`, `veth`, `virbr`, `cni`, `flannel`, `cali`, `lxc`, `lxdbr`, `podman`, `cilium_`, `tunl`, `weave`, `vxlan.calico`, `kube-ipvs0`, `kube-bridge`, `nodelocaldns`, `cbr0`, `nomad`, `incusbr`, `vboxnet`, `vmnet`, `antrea-`, `ovn-k8s-`, `genev_sys` or `vxlan_sys` are left out, so a Docker, Kubernetes or Nomad host's list stays meaningful.
- `br0`, bonds, VLANs, WireGuard, Tailscale and ZeroTier are kept.
- `ip` is always in `ips`.
- The list is capped at 16 addresses: the lowest 16 are kept, and when `ip` is not among them it replaces the 16th.

**Containers.** An agent in a container reports the container's own network namespace (its `eth0` address, for example `172.17.0.3`), not the host's, unless it runs with host networking (`--network host` / `hostNetwork: true`). Every Docker-bridged agent tends to report the same 172.17.0.x, so the Fleet hover says "(container network)". With IMDS hop limit 1 a containerized agent gets no instance metadata; with hop limit 2 (the AL2023 default) it does, so `ec2.local_ipv4` is the instance's address while `ip` is the container's. Run the agent with host networking to report the host's addresses.

**Refresh.** `ip` and `ips` are re-read on every discovery pass (60s). A changed address is reported on the second discovery pass that sees it (within about 2 minutes), so a brief flap during `netplan apply` or a DHCP rebind does not change the tag. A pass with no usable IPv4, or a failing interface list, keeps the previous value (so a host that loses its last IPv4 keeps reporting the old one until the agent restarts). The EC2 keys are refreshed hourly with the other AWS tags. A changed ip updates the agent's tags and its checks' tags; the agent's assignment is re-sent only when a check selected on ip (directly or through a tag rule) is added or retired.

> **⚠ Selecting on `ip`.** Checks selected on `ip` (`on: { tags: { ip: [...] } }`, or through a tag rule that matches `ip`) are retired when the address changes, which closes their open incidents. Prefer host globs.

**Precedence.** Facts are the lowest-precedence tags, below the enrollment token's tags (see [Discovery rules](#discovery-rules)), so every tag you set overrides them. An agent.yaml tag with a fact key (for example `os: centos`) replaces the fact on the host, but central still ranks that key lowest, so a token tag or tag rule with the same key wins over it. (Agents older than 0.3.6 report no facts, so central keeps their agent.yaml tags at agent.yaml precedence, whatever their key.) Central ranks `ip`, `ips`, `ec2.local_ipv4` and `ec2.public_ipv4` as facts only for agents of 0.7.4 or later; an older agent's agent.yaml tag with one of those keys keeps agent.yaml precedence. To override a fact fleet-wide, use a tag rule.

**Using them.** Facts work everywhere tags do: the dashboard tag filter (`tag=os_version:24.04`), alert rules (`match: { tags: { os: [ubuntu] } }`), discovery rules and agent checks (`on: { tags: { virt: [ec2] } }`), tag rules and mutes. Settings → Fleet shows **OS** (`os_name`, else `os` and `os_version`, with `kernel` and `arch` beneath it) and **Platform** (for example `AWS EC2 t3.large · us-east-1b`, `KVM`, `Container` or `Physical`); fact tags are not repeated as badges in the Tags column. The dashboard's By server group header shows the same after the host name. Agents older than 0.3.6 report no facts and show blanks.

- Selectors match tag values exactly, so `on: { tags: { ip: ["10.20.30.106"] } }` and `tag=ip:10.20.30.106` work, but `ips` is one comma-joined string and is not useful in selectors.
- Addresses change (DHCP, rebuilds), so host globs are usually the better selector.
- Settings → Fleet shows an **IP** column: `ip`, with `public <ec2.public_ipv4>` and `also <other addresses>` beneath it, all matched by the filter; hover for the full `IPv4:` list.
- For the [MCP server](#mcp-server): `dashboard` with `tag=ip:<address>` finds the server with an address.
- The By server group header shows the ip after OS and platform, and an agent check's page shows it next to the host.

**Upgrade order: upgrade central first.**

- A new agent on an old central: facts rank as agent.yaml tags there, so they override token tags and tag rules with the same key, and above 64 tags the old central drops keys from the end of the alphabet (`role`, `team`, `tier`), which breaks routing. Tag rules that match `ip`/`ips` only work on central 0.7.4+; on an older central, or after a rollback, they stop matching and checks scoped by the tags they set are retired.
- Agents older than 0.3.6 compute the same tags as before on the new central: central ranks reported tags as facts only for agents of 0.3.6 or later (by the version the agent reports), so an old agent's agent.yaml tags named `os`, `os_version`, `os_name`, `kernel`, `arch`, `virt`, `instance_type` or `availability_zone` keep agent.yaml precedence. Once an agent is upgraded, those keys are facts: an agent.yaml tag with such a key still replaces the agent's own value, but a token tag or tag rule with the same key now wins over it. Rename such agent.yaml tags before upgrading the agent, or set them with a tag rule instead.
- Tag rules with `runs` work with agents of any version: they read only the inventory central already stores.
- Before downgrading central below 0.3.6, delete every tag rule that uses `runs` (Settings → Tag rules). Otherwise the older central does not start (`no valid config: … unknown key "runs"`); recover with the SQL in [Recovery: central will not start because of a UI object](#recovery-central-will-not-start-because-of-a-ui-object), using `kind = 'tag_rule'`.

### Auto-watch and approval

Discovered pm2, java and node items, disks, and cpu/memory/io are watched automatically. systemd units wait for approval. A Docker container is watched when its restart policy is `always` or `unless-stopped`, and waits otherwise (see [Containers](#containers)). A watched item gets a check named `<host>:<kind>:<identity>` (interval 30s, fail threshold 3, severity `critical` unless `discovery.severity` says otherwise; disks differ, see [Disk space](#disk-space)). Host checks are named `<host>:cpu`, `<host>:memory` and `<host>:io`, and have their own defaults (see [CPU, memory and IO](#cpu-memory-and-io)). A watched process that disappears goes down and alerts; it stays assigned. Every agent also has a heartbeat check `<host>:agent` that opens an incident when the agent goes silent.

**Restarts and crash loops.** A pm2 app or systemd unit whose restart counter went up since the last run reports one warning, `restarted (7 restarts)`. One warning between up results does not reach the fail threshold, so a single restart (a deploy, say) never alerts. A service that keeps restarting does: the agent remembers the runs at which the counter went up, and while 3 of them fall within the last 10 minutes the check stays at warning, `crash loop: 4 restarts in the last 10m (online now)`, so it reaches the fail threshold and opens an incident. From 6 such runs within 10 minutes the check is down, which lets a rule with `level: [down]` page for it. It counts runs, not restarts: a deploy that restarts every instance at once is one run. The incident resolves once fewer than 3 of those runs remain in the window, about 10 minutes after the restarts stop. The limits are fixed (3 and 6 runs, 10 minutes) and the memory is the agent's own: restarting the agent starts the count again. A systemd unit waiting in `auto-restart` is down at once, as before; an app with no instance online is down, as before.

Decide one item by hand with `POST /api/v1/discovery/decisions` (`{"agent_id": "<id or empty for all agents>", "kind": "systemd", "identity": "nginx.service", "action": "watch"}`, or `"ignore"`). `GET /api/v1/discovered` lists only the items that are waiting for approval (`?status=waiting`, the default) or ignored (`?status=ignored`), grouped across agents; watched items are checks and appear under `/api/v1/checks` (`owner: agent`, `source: discovered`).

- A decision upserts on its scope (one server, or all servers when `agent_id` is empty): posting `ignore` for a scope that has a `watch` changes that decision and keeps its id. A per-server decision beats an all-servers one, and decisions beat discovery rules.
- `"clear_server_watches": true` (all-servers ignores only) also removes every per-server watch decision of the item in the same transaction, so it stops everywhere; the response then lists them in `cleared`. Per-server ignores are kept.
- `GET /api/v1/discovery/decisions` gives each all-servers decision `reporting`: how many live servers report its item now (absent until agents are loaded).
- `DELETE /api/v1/discovery/decisions/{id}?action=ignore` removes a decision only while it is still an ignore: 404 when it is gone, 409 when it has since become a watch. Without `?action` any action is removed.
- `GET /api/v1/discovered?status=ignored` groups list their ignore decisions (`decisions`, all servers first, each with `display_host`), the rules that ignore them (`rules`, with host counts) and the count of build-tool daemons (`builtin`). An ignore decision for an item no server reports now (a gone disk, say) has its own group with `count: 0`.
- A java group's `hosts` carry each host's Java runtime (`vendor`, `version`, `vendor_source`; omitted when empty) and the group has `vendors`, its hosts counted by vendor over all hosts (`[{"vendor":"Eclipse Temurin","count":3},{"vendor":"","count":1}]`, most first, `""` for unknown). A discovered java check's `discovery` (below) has the same three fields. See [Java vendor](#java-vendor).
- `GET /api/v1/checks/{name}` of a discovered check has `discovery`: its `agent_id`, `kind` and `identity`, the `reason` it is watched (`decision`, `rule`, `default`, `kept` for a systemd unit still watched because it was watched before, or `unknown` while its agent has no computed assignment), the deciding `rule`/`rule_file` or `decision_id`/`decision_scope`/`decided_by`/`decided_at`, and `watched_on` (how many servers watch the item now). Every other check has `discovery: null`. The older `discovered` field (its `agent_id`, `kind` and `identity`) is deprecated and will be removed in the next minor release.
- Every decision create, change and delete is audited with its user: `discovery.decide` (with `previous_action`, empty for a new decision) and `discovery.undecide`.

**Upgrade order:** upgrade central before uptight-web. An older central does not list decisions in ignored groups (the Ignored tab then has no Watch again or Un-ignore buttons, and says central may be older). Check pages then show no reason line, and their Stop monitoring button works from the older `discovered` field.

### Disk space

Every agent watches the space and inode use of its host's local filesystems with no setup. Each one is a discovered item of kind `disk`, identified by its mount point, and a check of type `disk` under its server on the dashboard.

**What is watched**

- Every mounted filesystem of type ext2, ext3, ext4, xfs, btrfs, zfs, f2fs, jfs or vfat whose superblock is not read-only, one check per device. When a device is mounted several times, the mount point already watched wins, then a mount of the filesystem's root `/`, then the shortest path. Bind mounts and btrfs subvolumes therefore count once (btrfs subvolumes give one check, usually at `/`).
- Skipped:
  - mounts under `/run/`, `/snap/`, `/proc/`, `/sys/` and `/dev/`;
  - mounts whose path contains a container-runtime, Kubernetes, LXD/Incus/LXC or snapshot directory: `/var/lib/kubelet/`, `/var/lib/docker/`, `/var/lib/containers/`, `/var/lib/containerd/`, `/var/lib/lxd/`, `/var/lib/incus/`, `/var/lib/lxc/`, `/var/lib/k0s/`, `/var/lib/rancher/`, `/var/snap/lxd/`, `/var/snap/microk8s/`, `/kubelet/pods/`, `/kubelet/plugins/`, `/plugins/kubernetes.io/`, `/volumes/kubernetes.io~`, `/docker/overlay2/`, `/docker/zfs/graph/`, `/docker/btrfs/subvolumes/`, `/docker/devicemapper/mnt/`, `/containers/storage/`, `/io.containerd.` and `/.zfs/snapshot/`. They match anywhere in the path, so relocated roots (`/data/docker/…`, `/host/var/lib/kubelet/…`) are covered too. A volume mounted exactly at a runtime root, such as a dedicated `/var/lib/docker` or `/var/lib/containerd`, is still watched;
  - automount points (statfs would trigger the mount), ZFS snapshots, mount points that are not directories (containers bind-mount files such as `/etc/hosts`), and every network, FUSE, pseudo and read-only image filesystem (tmpfs, overlay, squashfs, iso9660, nfs, cifs, ceph, …).
- Disks present when the agent starts are reported at once. A mount that appears while the agent runs is watched once it has stayed mounted for `long_running` (5 minutes), so short-lived backup or snapshot mounts do not become checks.

**Naming:** `<host>:disk:<mount slug>`. `/` is `root`, `/root` is `root-dir`, and any other mount point is slugged like other discovered identities: `/var` becomes `app-01:disk:var` and `/var/lib/docker` becomes `app-01:disk:var-lib-docker`. The real mount point is in the message, on the check page and on the Discovered page. Names contain no `/`, so `app-01:disk:*` style globs in alert rules, mutes and services match every disk of a host.

**Defaults:** interval 60s, timeout 10s, fail threshold 2, recovery threshold 2 (change them with `defaults.by_type.disk` and `defaults.overrides`), severity `critical` unless `discovery.severity.disk` (or the rule) says otherwise. At or above `crit_pct` (or `inode_crit_pct`), or when the mount is gone (`/var not mounted`), a disk is down, which alerts and the UI show as CRITICAL (see [Alert rules](#alert-rules)); route it with `level: [down]`.

**Status:** percentages are df's: used = blocks in use, avail = blocks free for unprivileged users, and used % = used / (used + avail), rounded up like `df` (84.2% shows as 85% and is a warning). Root-reserved blocks therefore count as used, as in `df`. Inode % is used inodes / all inodes; it is not reported when the filesystem has no fixed inode count (btrfs, vfat) or for zfs.

| Status | When |
|---|---|
| up | space below `warn_pct` and inodes below `inode_warn_pct` |
| warning | space ≥ `warn_pct` (85) or inodes ≥ `inode_warn_pct` (85) |
| down | space ≥ `crit_pct` (95) or inodes ≥ `inode_crit_pct` (95), or the mount point is not mounted |
| unknown | statfs failed or timed out (5s), the filesystem reports no capacity, the mount table is unreadable or stale, the target is an automount point, the mount is hidden by a mount above it, or the mount changed since the table was read |

The worse of space and inodes wins. Messages look like `/var 91% used (45.2 of 50.0 GiB, 4.8 GiB free)`, with `, inodes 97% used` added when the inodes drive the status. The check page shows mount point, filesystem type, device, size, used, free, used % and inode %, and a usage history chart.

Every disk of the fleet, with its usage and where its thresholds come from, is on Inventory → **Disks** (`/inventory/disks`); see [Pages](#pages).

**Threshold levels**, lowest precedence first, merged field by field: the built-in 85/95/85/95, `discovery.disk`, then the matching watch rule's `disk:` block or the `agent_checks` entry's `disk:` block. Each value is 1–100, and at every level the effective `warn_pct` must be below `crit_pct` (and `inode_warn_pct` below `inode_crit_pct`). A rule's `disk:` block is checked against `discovery.disk`, so changing `discovery.disk` in git can make a UI rule invalid: central then rejects that config revision (and keeps running the previous one) until the rule is fixed.

Rule identities are globs where `*` does not cross `/`: `/tank/*` matches /tank/app but not /tank/app/logs; list each depth, for example `identity: ["/tank/*", "/tank/*/*"]`.

```yaml
discovery:
  disk: { warn_pct: 85, crit_pct: 95 }      # per-kind defaults
  severity: { disk: critical }
  rules:
    - name: ignore-efi
      action: ignore
      kind: disk
      identity: /boot/efi
    - name: boot-tight
      action: watch
      kind: disk
      identity: /boot
      disk: { warn_pct: 90, crit_pct: 97 }
    - name: data-volumes
      action: watch
      kind: disk
      identity: ["/data*", "/data*/*"]
      disk: { warn_pct: 75, crit_pct: 90 }

agent_checks:
  - name: db-data-disk          # expected mount: down from the start if /data is not mounted
    kind: disk
    target: /data
    severity: critical
    on: { tags: { role: db } }
    disk: { warn_pct: 80, crit_pct: 90, inode_warn_pct: 80, inode_crit_pct: 90 }
```

`disk:` blocks are allowed only on `kind: disk` watch rules and `kind: disk` agent checks. An `agent_checks` disk entry can also watch a mount the built-in filters skip, such as an NFS share (named `<host>:<name>` like every agent check).

**Failure modes**

- A watched mount that is unmounted goes down with `/data not mounted`; the check stays. If the disk is gone for good, click **Stop monitoring on `<host>`** on its check page (a per-server ignore decision that retires the check) or add an ignore rule. To undo it, use **Watch again** or **Un-ignore** in Discovered > Ignored, which lists mounts no server reports any more too.
- A hung mount (dead iSCSI/EBS device, stuck NFS share) reports unknown with `statfs /data: timed out after 5s`, then `statfs /data: still blocked by an earlier call` until the call returns. The agent never waits on it, and keeps at most one blocked call per mount point.
- An `agent_checks` target that is an automount point reports unknown, without touching it.

**Disk usage history**

- Every disk result stores its used % and inode %, up results included. The hourly roll-ups keep each hour's peak, for 400 days by default (`retention.hourly`).
- The check page's History tab shows a **Disk usage** chart of peak used % per bucket for the selected range: 24h and 7d per hour, 30d and 90d per UTC day.
  - Dashed lines mark the current effective `warn_pct` and `crit_pct` (earlier points may have been judged against other thresholds), and a lighter line shows inode %, when known.
  - Hovering a point shows its value.
  - A summary line reads like `Peak 91% on 2026-11-10 14:00 UTC; now 62%`.
- Right after the upgrade, the chart says `No usage history yet`, and it fills from then on.
- `GET /api/v1/checks/{name}/history` buckets carry `max_value` (peak used %) and `max_value2` (peak inode %). They are `null` for other checks, for hours without a disk result, and for inode-less filesystems. `GET /api/v1/checks/{name}` carries `disk_spec`, the effective thresholds.
- Limit: results an agent sends more than 3 hours late (after an outage; it buffers up to 24h) are stored and listed under Recent results, but the history bar and the usage chart show those hours empty, because hourly roll-ups cover the last 3 hours only. This includes the hours of a central outage longer than about 2 hours.

**Fill-time forecast**

Central estimates when each disk reaches its critical threshold and when it is full, from the hourly peaks above, and shows it as `full in about 3 days`, `not filling` or nothing (no estimate yet). Nothing new is collected or stored.

- **Where:** Inventory → Disks has a **Forecast** column (hover for the detail; sort by it to see the disks that fill up first), a disk check's page has a **Forecast** row under Latest run and a line under the usage chart, and the dashboard's Detail column (and a server's check list) adds it to a filling disk's message: `/var 87% used (43.5 of 50.0 GiB, 6.5 GiB free) · full in about 3 days`. Space and inodes are forecast separately, and the one that reaches critical first leads (`inodes full in about 2 weeks`).
- **How:** every 15 minutes the leader fits a straight line (least squares) to each disk's hourly peak used % (and inode %) of the last 7 days, and runs it forward from the last hour at that rate.
  - **Cleanups and log rotation:** a drop of 5 points or more within 3 hours starts the series again, so the trend is the one since the last big drop. When that leaves less than a day and the week has two or more such drops (a disk cleaned up regularly), the trend is that of its daily highs instead, so the forecast says when the peaks reach critical. A single cleanup less than a day ago gives no estimate until a day has passed.
  - **No estimate** (shown as `–`, hover for why): less than a day of history or fewer than 12 hourly points, nothing reported in the last 3 hours, a cleanup less than a day ago, or no clear trend (the line explains less than half the variation, or the series ends lower than it began).
  - **Not filling:** growth below 0.1 points a day, shrinking, or so slow that critical is more than 90 days away (`not filling soon`). Estimates are capped at 90 days.
  - **Rounded, never a date:** `less than an hour`, `about 5 hours`, `about a day`, `about 3 days`, `about 2 weeks`, `about 2 months`. It is an estimate from the recent trend; a deploy or a cleanup changes it.
  - Forecasts live in memory: after a restart or failover they come back within a minute.
- **Warning (Team, off by default):** `forecast_warn_days: N` makes an up disk a warning when its forecast reaches critical within N days (1–90; 0 is off). It goes through the usual fail threshold, alert rules and incidents, with the estimate in the message: `/var 72% used (36.0 of 50.0 GiB, 14.0 GiB free), critical (95%) in about 3 days`. Like a held certificate warning, only the evaluation changes: the stored history keeps the measured result. A disk already at critical is down anyway, and a disk that dropped 5 points or more since the last forecast (a cleanup) gets no warning until the next one. Set it in `defaults`, `defaults.by_type.disk` or `defaults.overrides` (or on an `agent_checks` disk entry); without the Team edition it loads with a warning and does nothing. The disk check page's Settings list shows it (`Forecast warning: when critical is 7 days away or less`), as does `settings.forecast_warn_days` in `GET /api/v1/checks/{name}`, with `settings.forecast_warn_days_not_running` saying why when the edition lacks it.

```yaml
defaults:
  by_type:
    disk: { forecast_warn_days: 7 }   # Team: warn a week before a disk reaches critical
  overrides:
    - match: { env: dev }
      forecast_warn_days: 0           # not in dev
```

- **API:** `forecast` on each `GET /api/v1/inventory/disks` row and `disk_forecast` on `GET /api/v1/checks/{name}`: `state` (`filling`, `not_filling` or `unknown`), `reason` (`too_little_history`, `recent_drop`, `no_recent_data`, `irregular`; for not filling `flat`, `shrinking` or `slow`), `resource` (`space` or `inodes`, the one the headline is about), `summary`, `critical_in_hours` and `full_in_hours` (`0` when already there, `null` past 90 days or without an estimate), `computed_at`, and `space` and `inodes` (`null` without inode figures), each with `state`, `reason`, `method` (`hourly` or `daily_peaks`), `rate_pct_per_day`, `since`, `now_pct`, `critical_pct`, `critical_in_hours`, `full_in_hours`, `critical_in` and `full_in` (the rounded text). `forecast` is `null` until central's first forecast after it starts. Dashboard and server rows of a filling disk carry `disk_forecast`, the summary.

**ZFS**

- One check per mounted dataset. Its percentage counts the dataset's own data against what it can still use, and leaves out snapshots and child datasets, like `df`.
- When the pool fills up, every dataset on it goes down at once. Pool capacity needs `zpool list`, which the agent will not run.
- Inodes are not reported for zfs (its inode counts follow free space).
- Examples: a tighter rule for data datasets, and an ignore rule for Proxmox container datasets:

```yaml
discovery:
  rules:
    - name: zfs-data-tight
      action: watch
      kind: disk
      identity: ["/tank/*", "/tank/*/*"]
      disk: { warn_pct: 80, crit_pct: 90 }
    - name: ignore-proxmox-ct
      action: ignore
      kind: disk
      identity: ["/rpool/data/subvol-*"]
```

**Tuning and limitations**

- Before a fleet rollout, run `uptight-agent test` on a few hosts to see which disks will be watched, or start with `discovery.severity.disk: warning`.
- Against disks that hover around `warn_pct`, set `defaults.by_type.disk.recovery_threshold: 5`.
- Percentages are lax on huge volumes (5% of 20 TiB is 1 TiB) and tight on tiny ones (`/boot`): use rules like `boot-tight` and `data-volumes` above.
- statfs cannot see LVM thin-pool or VDO fullness, or btrfs metadata exhaustion (ENOSPC with free space).
- NFS and other network mounts are never discovered; add an `agent_checks` disk entry for one.

**Upgrade order:** upgrade central first. An older central drops disk inventory items (it logs `invalid kind "disk"`), and an older agent assigned a disk agent check logs `unknown check kind "disk"` and sends no results for it. Disk check pages show no Disk usage chart until central is upgraded.

### CPU, memory and IO

Every agent from 0.6.0 on watches how hot the box it runs on is, with no setup. That box can be a VM, bare metal or a container (LXC, Docker, Kubernetes). Each agent gets three discovered, automatically watched checks under its server on the dashboard: `<host>:cpu` (type `cpu`), `<host>:memory` (type `memory`) and `<host>:io` (type `io`). They alert when a line is crossed; graphs stay in Grafana.

**What is measured**

- **cpu**: busy % = 100 − idle − iowait, over all CPUs, from `/proc/stat` deltas.
- **memory**: used % = 1 − MemAvailable / MemTotal, from `/proc/meminfo`, plus OOM kills, from the `oom_kill` counter in `/proc/vmstat`.
- **io**: the busy % (`%util`, the share of time the device had IO in flight) of the busiest whole disk, from the `io_ticks` deltas of `/proc/diskstats`. Partitions and `loop*`, `ram*`, `zram*`, `sr*` and `fd*` devices are skipped; whole `dm-*` and `md*` devices count. The message names the device.
- **pressure** (PSI), where the kernel has it: the `some` share of `/proc/pressure/cpu`, `memory` or `io` (the time at least one task was stalled on that resource) over the same window.

The agent only reads files under `/proc` and `/sys/fs/cgroup`; it runs no command and keeps the readings in memory only. It takes one sample every observe interval (`observe_interval`, 10s), and each check result (every 60s) is the **rolling average over `window`** (5 minutes by default), so a short spike never alerts. The reads are bounded (2s): a hung read (lxcfs is a FUSE filesystem) adds no sample, and the checks report unknown `samples stale since …` once the newest sample is older than three observe intervals.

**Warm-up.** After an agent starts (and after a counter reset), the checks collect samples for one window before judging. Until then a result reads like `collecting samples: 2m of the 5m window; cpu 34% busy so far`: it is shown on the check page as the latest measurement but is not stored (so an agent restart never lowers the check's up %), and it never opens, resolves or changes an incident or becomes a `no data` warning. An OOM kill during warm-up still gives a normal warning. An incident open across an agent restart neither resolves nor changes level (warning to down) for that one window; its escalation chain carries on as usual.

**In a container** the agent measures the container, not the host it shares a kernel with:

- **cgroup v2** (preferred): when `/sys/fs/cgroup` holds `memory.max` or `cpu.max`, the agent sees its container's own cgroup namespace (Docker, Kubernetes, LXC/LXD, Proxmox) and reads `cpu.stat`, `cpu.max`, `cpuset.cpus.effective`, `memory.current`, `memory.max`, `memory.stat`, `memory.events` and `{cpu,memory,io}.pressure` there. In Docker with `--cgroupns=host` it follows the `0::` path of `/proc/self/cgroup`. In a system container (LXC) the container's root cgroup is used, never the agent's own service cgroup.
- **cgroup v1** (fallback, only when a container marker is found): `cpuacct.usage`, `cpu.cfs_quota_us`/`cpu.cfs_period_us`, `memory.usage_in_bytes`, `memory.limit_in_bytes`, `memory.stat`, `memory.oom_control`. v1 has no pressure.
- cpu % = the container's CPU time / (its quota in CPUs, or its CPUs when unlimited). memory % = (usage − inactive file cache) / limit, which is what `docker stats` and the OOM killer use; when the limit is `max` or above the host's memory, `MemTotal` (lxcfs-aware) is used instead. OOM kills come from the cgroup's `oom_kill`.
- io: `/proc/diskstats` in a container shows the host's disks. Their busy % is reported, stored and charted as `host disk sda 96% busy (5m avg)`, but in a container **only io pressure sets the io status** (warning at `pressure_warn_pct`), so a neighbor's IO never pages a quiet container. A quiet lxcfs container whose diskstats lists no active disk reports `io: no disk activity visible` (up).
- The item's description on the Discovered page says `host`, `container (cgroup v2)` or `container (cgroup v1)`, and the check page's **Measured on** row says `this host` or the container's cgroup version.

**Limits**

- **Proxmox** sets an LXC container's limits on the parent of the cgroup the container sees, so the agent reads `max` and falls back to `/proc/meminfo` and the CPU count, which lxcfs (always on in Proxmox) already scopes to the container. Proxmox `cpulimit` is invisible to the container: a container capped at 2 of 8 cores reads 25% when saturated, so its cpu check never alerts.
- An agent run as a **Kubernetes DaemonSet** measures its own pod, not the node. Run the agent on the node (systemd) to watch the node.

**Container hosts.** On a host that runs Kubernetes, Docker or LXC, the host's OOM kills and memory pressure include kills and stalls inside its containers, so the message says `(including inside containers)`. A pod hitting its own memory limit makes the host's memory check a warning for one window. Quiet such hosts with a watch rule for memory with `severity: info` and `memory: { pressure_warn_pct: 0 }`, or ignore memory on them.

**Memory accounting.** On ZFS hosts (host mode), the ARC above its minimum size counts as available, since the kernel leaves it out of MemAvailable. Reserved hugepages count as used.

**False alarms to know about**

- On NVMe, SSD and RAID devices, `%util` (io busy %) reaches 100% long before the device is saturated, because it counts time with any request in flight. On busy database servers prefer raising `io.crit_pct` or relying on io pressure.
- cpu busy % includes steal time on cloud VMs.

**Status**

| Status | When |
|---|---|
| up | below `warn_pct`, pressure below `pressure_warn_pct`, no OOM kill in the window |
| warning | ≥ `warn_pct`, or pressure ≥ `pressure_warn_pct`, or an OOM kill in the window (memory) |
| down | ≥ `crit_pct`; never from pressure or an OOM kill |
| unknown | the source is unreadable, the samples are stale, or a read hung |

Percentages are rounded to whole numbers before they are compared (89.5% shows as 90% and is a warning). An OOM kill keeps the memory check at warning (or worse) for as long as it is inside the window: with the defaults it alerts after two results and resolves about seven minutes after the last kill. The message says `OOM killer ran N times since <time> UTC`.

**Thresholds and defaults**

| Kind | `warn_pct` | `crit_pct` | `window` | `pressure_warn_pct` | Severity |
|---|---|---|---|---|---|
| cpu | 90 | 95 | 5m | 40 | `critical` |
| memory | 90 | 95 | 5m | 40 | `critical` |
| io | 90 | 95 | 5m | 40 | `critical` |

- Interval 60s, timeout 10s, fail threshold 2, recovery threshold 2: change them with `defaults.by_type.cpu` (or `memory`, `io`) and `defaults.overrides`.
- Levels, lowest precedence first, merged field by field: the built-ins, `discovery.cpu|memory|io`, the matching watch rule's `cpu:`/`memory:`/`io:` block, then the `agent_checks` entry's block.
- `warn_pct` and `crit_pct` are 1–100 and the effective `warn_pct` must be below `crit_pct` at every level; `window` is 1m–30m; `pressure_warn_pct` is 0–100, and 0 turns pressure off. As for disks, a rule's block is checked against `discovery.<kind>`.
- Severity: the rule's, else `discovery.severity.<kind>`, else the table above. CPU or IO running hot should not page by default; memory risks the OOM killer.
- **Routing.** All three are severity `critical` by default: 90% (and pressure stalls or an OOM kill) is a warning, 95% is down. With a paging route like `match: { severity: critical, level: [down] }`, only 95% pages and the warnings go to the routes without `level`. Set `discovery.severity.<kind>` (or a rule's `severity`) to change it. 95% reads CRITICAL in alerts and the UI; `level: [down]` still routes it.

**Pressure (PSI)** needs kernel 4.20 or later. It is absent on Ubuntu 18.04's 4.15 kernel and on kernels booted with `psi=0`; there it is silently skipped, never unknown. Pressure can raise a check to warning but never makes it down. The message adds `; memory pressure: tasks stalled 47% of the last 5 minutes`.

**Tuning and ignoring**

```yaml
defaults:
  by_type:
    cpu: { recovery_threshold: 3 }

discovery:
  cpu:    { warn_pct: 90, crit_pct: 95, window: 5m, pressure_warn_pct: 40 }
  memory: { warn_pct: 90, crit_pct: 95, window: 5m, pressure_warn_pct: 40 }
  io:     { warn_pct: 90, crit_pct: 95, window: 5m, pressure_warn_pct: 40 }
  severity: { cpu: critical, memory: critical, io: critical }
  rules:
    - name: build-boxes-no-cpu
      action: ignore
      kind: cpu
      on: { host: ["build-*"] }
    - name: db-memory
      action: watch
      kind: memory
      on: { tags: { postgres: ["yes"] } }
      memory: { warn_pct: 85, crit_pct: 92 }

agent_checks:
  - name: db-mem-tight          # replaces the discovered memory check on db hosts
    kind: memory
    severity: critical
    on: { tags: { role: db } }
    memory: { window: 1m }
```

An `agent_checks` entry of kind `cpu`, `memory` or `io` takes no target; it replaces the discovered item of its kind on the hosts it matches and is named `<host>:<name>`. To stop watching one host's check, click **Stop monitoring on `<host>`** on its check page, or post a decision (`{"agent_id": "<id>", "kind": "cpu", "identity": "cpu", "action": "ignore"}`).

**Storage.** No separate time series is kept. Each result stores one number (the busy or used %) and, when known, the pressure % in the existing result history, the same two columns disk results use: about 4,300 rows per agent per day (3 checks × 1,440), kept for `retention.raw` (30 days by default; about 130M rows for 1,000 agents), with each hour's peaks kept for `retention.hourly`. Warm-up results store no number. The check page shows the same small usage chart as a disk (**CPU busy %**, **Memory used %**, **Disk busy %**, with pressure as the second series), and under Latest run where it was measured, the value, the window, the CPUs or limit, the OOM kills, the busiest disk and the pressure.

**Messages**

- `cpu 93% busy (5m avg, 4 CPUs)`; in a container `cpu 93% busy (5m avg, of container limit 2 CPUs)`
- `memory 91% used (7.3 of 8.0 GiB, 5m avg)`; in a container `memory 91% used (466.0 of 512.0 MiB limit, 5m avg)`
- `disk sda 96% busy (5m avg)`; in a container `host disk sda 96% busy (5m avg)`
- `memory 62% used (5.0 of 8.0 GiB, 5m avg); memory pressure: tasks stalled 47% of the last 5 minutes`
- `memory 71% used (5.7 of 8.0 GiB, 5m avg); OOM killer ran 2 times since 14:00:00 UTC`
- `io pressure: tasks stalled 12% of the last 5 minutes (host disks not visible)`, `io: no disk activity visible`
- `collecting samples: 2m of the 5m window; cpu 34% busy so far`
- unknown: `cpu: read /proc/stat: …`, `samples stale since 2026-11-10T14:00:00Z`

**Upgrade order:** upgrade central and uptight-web first; see [Upgrading to 0.6](#upgrading-to-06).

### Containers

From 0.10.0 the agent watches Docker containers on Linux. It is free in every edition, and containers do not count as hosts.

**The socket.** The agent talks to the Docker Engine through `/var/run/docker.sock`, and only when that path is the socket itself (not a symlink), owned by root, its group is root or docker, and it is not world-writable. Anything else could be a fake engine a local user planted. Run the agent on the host as root, as the packaged systemd unit does. Not supported yet (later releases will have recipes):

- A TCP socket or a socket proxy: the agent never reads `DOCKER_HOST` and never dials TCP.
- An agent in a container with the host's socket mounted: the container's `/etc/group` has no `docker` group with the socket's group id, so the socket is refused. It works only if you add one (`groupadd -g <gid> docker`, as the `entry.sh` in `scripts/check-containers.sh` does).
- Podman.

**What it reads.** Only GET requests: `/_ping`, `/version`, the container list, each container's inspect, and the engine's `oom` events between two past times. An inspect answer includes a container's environment, command and mounts; the agent drops them while decoding, so they are never kept, logged or sent. Of its labels it keeps only the compose project, service and container number, `org.opencontainers.image.version` and `.revision`, `uptight.name` and `uptight.watch`. It never starts, stops or changes anything. It lists the running containers every 10 seconds and all of them every minute, in its own goroutine, so a hung socket never delays the other checks.

**Items.**

- Each compose service (its replicas grouped) or standalone container becomes an item of kind `container` once it has existed for `long_running` (5 minutes). Its identity is its `uptight.name` label, else `<project>/<service>`, else the container name. An `uptight.name` shared by containers of different compose projects is ignored (logged once), and those containers fall back to `<project>/<service>`.
- The Docker Engine is an item of kind `container-runtime` (identity `docker`), checked as `<host>:docker-daemon`.
- Some containers are only counted, never inventoried: Kubernetes pods, swarm tasks, `docker compose run` one-offs, CI and build containers (GitLab runner, Testcontainers, BuildKit), dev containers and the agent's own container. So are `docker run --rm` containers and containers with a name Docker generated (such as `focused_turing`, without a compose label), unless they carry an `uptight.name` or `uptight.watch` label. The server page lists the counts under "Not inventoried".

**What is watched.** For a container item, the first of these that applies decides: a decision (Discovered, Inventory → Containers or the API), the first matching [discovery rule](#discovery-rules), the `uptight.watch` label (`true` watches, `false` ignores), then the default. By default a container is watched when any of its replicas has restart policy `always` or `unless-stopped`. Every other one (compose only, `on-failure`, `no`) waits for approval, so review apps and CI stacks never page by default. By default `<host>:docker-daemon` is watched whenever the agent reports the engine (not with `containers.enabled: false`); a decision or a rule of kind `container-runtime` can ignore it. While it is watched, the systemd units `docker.service` and `containerd.service` default to ignored ("covered by `<host>:docker-daemon`"); a decision or rule can still watch them.

A watched container's check is `<host>:container:<identity>`, lower case, with `/` and other characters outside `a-z0-9._-` turned into `-` (`app-01:container:shop-web`). It runs every 60s, goes down after 2 failures and recovers after 2, with severity `critical` (change them with `defaults.by_type.container` and `discovery.severity`). `<host>:docker-daemon` (type `container-runtime`) has the usual agent check settings.

**Statuses.**

| Status | When |
|---|---|
| down | No container is running, paused or restarting (they exited, are dead or were created and never started); every replica is unhealthy; 6 crash-loop runs in 10 minutes; or every container is gone and the watch was chosen (a decision, a rule, `uptight.watch=true` or an `agent_checks` entry). |
| warning | Some replicas are stopped or paused; some are unhealthy; 3 crash-loop runs in 10 minutes; it restarted after an out-of-memory kill in the last 10 minutes (read from Docker's `oom` events); a health check has been starting for more than 15 minutes; or every container is gone and it was watched by default (the check is retired an hour later). |
| up | Otherwise, for example `running 2/2 · healthy · nginx:1.27 · up 3h`. |

- A crash-loop run is a check run that saw a replica's restart count go up or a new container in it. A restarting container counts toward the crash loop, not as stopped.
- A deploy is quiet: new containers with a different image reference replacing healthy ones are not a run, and the message says `recreated: nginx:1.27.3 -> nginx:1.27.4`. The image is compared by reference (name and tag), not content: redeploying the same tag, such as `:latest`, counts as a run, and so does a replacement for a container that had failed. Three of those in 10 minutes can warn.
- Restarts done by a restart of dockerd are not counted.
- A container whose identity has just lost its last container is held 30 seconds before it reads removed, so a compose recreate never flashes removed.
- When the agent starts and a container restarted in the last 10 minutes, its check holds an up result (the check keeps its last status) until those restarts are out of the window, so an agent restart does not resolve a crash loop only to open it again.

**While the daemon is unreachable** (the socket is gone or refused, or the engine does not answer in time), only `<host>:docker-daemon` goes down, with the reason. The container checks send no result: they keep their last status, and their page says "No result since …" with a link to the daemon check. The inventory keeps the last containers. That holds while the agent keeps running: an agent that starts while the daemon is unreachable (a reboot with Docker not up yet, say) has no container list, so chosen container checks keep their last status and default-watched ones are retired an hour later, as for removed containers. They come back once Docker answers.

**Health output and secrets.** The check page shows the last health-check output of an unhealthy or starting container, at most 200 bytes. On the host, before it is sent, credential shapes are replaced with `[redacted]` (URL passwords, `password=`, `token=`, `api_key=`, `authorization:` and similar, Bearer and Basic values), then so is every value of the agent's secrets file and its `UPTIGHT_SECRET_*` variables.

**agent.yaml.**

```yaml
containers:
  enabled: auto   # auto (the default), true or false
```

- `auto`: watch Docker when `/var/run/docker.sock` exists and qualifies; report nothing otherwise.
- `true`: the same, but a missing or refused socket shows `<host>:docker-daemon` down with the reason.
- `false`: the agent never connects to the socket. On a host with a qualifying socket it reports Docker as disabled: central retires the host's discovered container checks with the reason `containers turned off on the agent (containers.enabled: false)`, and removes `<host>:docker-daemon` as an ignored item (reason `check removed from assignment`). `agent_checks` entries of kind `container` come from the config, so they stay and report unknown (`containers are off on this host (containers.enabled: false in agent.yaml)`) until you change them.

Agents older than 0.10.0 reject the `containers` key.

**`uptight-agent test`** lists the container items and prints a line such as `Runtimes: docker 29.5.2 (API 1.54) at /var/run/docker.sock · 7 containers, 5 running · 4 items · not inventoried: auto-remove 1, kubernetes 2`, or why there is none (`Runtimes: none (containers.enabled: false)`).

**Where to see them.** Inventory → Containers (see [Pages](#pages)), each container check's page, and the Containers section of the server's page; `GET /api/v1/inventory/containers` and the MCP tool `list_containers`. Central keeps the latest detail of each check (replicas, image, health output, restarts) in memory only, so after a central restart or failover it is blank until the next result, normally within a minute. Status, history and incidents are not affected.

**Upgrade order:** central first, then uptight-web, then agents; see [Upgrading to 0.10](#upgrading-to-010).

**Testing it.** `make check-containers` (`scripts/check-containers.sh`) runs central, PostgreSQL and the agent on a real Docker Engine, with a compose stack, a crash loop, an unhealthy container and one-offs, and checks the result through the API (about 5 minutes; `DOCKER_HOST=unix:///path/docker.sock` picks the engine, `PULL=1` pulls missing images, `KEEP=1` leaves it running). `make check-containers-agent` (`scripts/check-containers-agent.sh`) runs the agent's own test against the engine.

### Discovery rules

Rules in the config directory decide many items at once; the first matching rule wins, after per-item decisions. See `examples/config/agents.yaml`.

```yaml
discovery:
  severity: { systemd: warning }
  rules:
    - name: web-units
      action: watch                       # or ignore
      kind: systemd
      identity: [nginx.service, "app-*.service"]
      on: { tags: { role: web } }         # optional: host and tags selectors
      health_url: http://127.0.0.1:8080/healthz   # optional, probed by the agent
```

A watch rule of kind `disk` may carry a `disk:` block, and one of kind `cpu`, `memory` or `io` a block of the same name (`cpu:`, `memory:`, `io:`) with `warn_pct`, `crit_pct`, `window` and `pressure_warn_pct`; `agent_checks` entries of those kinds take the same blocks. See [Disk space](#disk-space) and [CPU, memory and IO](#cpu-memory-and-io).

Rules of kind `container` and `container-runtime` decide [Docker containers](#containers) and the Docker Engine; `discovery.severity` takes both kinds (the default is `critical`). A `container` rule may also select by `image`:

```yaml
discovery:
  rules:
    - { name: ignore-sidecars, action: ignore, kind: container, image: ["oauth2-proxy/*", "datadog/agent"] }
    - { name: shop, action: watch, kind: container, identity: ["shop/*"], severity: warning }
```

- An image pattern matches the image name with the registry host, Docker Hub's `library/`, the tag and the digest removed: `oauth2-proxy/*` matches `quay.io/oauth2-proxy/oauth2-proxy:v7.6.0`, `nginx` matches `docker.io/library/nginx:1.25`, and `shop/api` matches `123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop/api:sha-1a2b`. In a pattern `*` matches any text, `/` included, and `?` one character.
- Write patterns in that form, lower case. A pattern with a registry host, tag or digest is a config error that names the form to use, and so is `image` on any kind but `container`.
- A rule with `image` matches only containers whose image matches one of its patterns, on top of its `identity` and `on`. When every container of a watched identity is gone, an image rule keeps deciding it by its last image, its `severity` included.
- `identity` globs follow `path.Match`, so `*` does not cross `/`: `shop/*` matches `shop/web`.
- `health_url` and `expect` are not supported for container kinds.

`agent_checks` add checks (`tcp`, `http`, `disk`, `cpu`, `memory`, `io`, a pm2/java/node/systemd target, or `kind: container` with `target:` set to a container identity, without `|` or variables) to every agent matching `on`, and `tag_rules` add tags to matching hosts. Agent tags, lowest precedence first: [host facts](#agent-facts), the tags of the enrollment token the agent enrolled with, AWS (`cloud`, `region`, `instance_id`, EC2 instance tags), `tag_rules`, then `tags` in agent.yaml. `host` (the display host) and `agent` (the agent id) are always set and cannot be overridden.

Every agent check takes its `env` from the agent's effective `env` tag; an agent with no `env` tag gets `env: unknown`, which `match: { env: prod }` alert rules do not match. EC2 instance tags arrive as `ec2.<key lowercased>` (an `Env` tag becomes `ec2.env`), so they never set `env` by themselves. Map them with one tag rule per value:

```yaml
tag_rules:
  - name: ec2-env-prod
    match: { tags: { ec2.env: [prod, production] } }
    tags: { env: prod }
  - name: ec2-env-staging
    match: { tags: { ec2.env: [staging] } }
    tags: { env: staging }
```

Tag rules can also match on what a server runs, with `runs`:

```yaml
tag_rules:
  - name: app-servers
    match: { runs: [pm2, node, java] }
    tags: { role: app }
  - name: billing-hosts
    match: { host: "app-*", runs: ["java:billing*", "systemd:billing.service"] }
    tags: { team: billing }
```

- Each entry is a kind (`pm2`, `java`, `node` or `systemd`), or `kind:glob`, where the glob is matched against the item's identity: the pm2 app name, the jar or main class, the node script path, or the systemd unit name. `container` and `container-runtime` (0.10.0) are allowed bare only, never `container:<pattern>`: a per-container pattern would flip the host's tags whenever the daemon or a container goes away. `disk`, `cpu`, `memory` and `io` are not allowed, since every host has them. An unknown kind, an empty pattern, a malformed glob and an empty list are config errors.
- `runs` is ANDed with `host` and `tags`; within `runs`, one entry matching one inventory item is enough.
- It reads the agent's raw inventory (what it last reported, whether watched, ignored or waiting), never the watch/ignore decisions. So a discovery rule scoped by a tag that a `runs` rule sets is not circular. When the inventory changes so that the rule no longer matches, the tag goes away at the next push, and checks, assignments and their tags are recomputed as for any other tag change.
- Do not scope watch/ignore rules, `agent_checks`, alert routing or mutes by a tag set from `java` or `node` entries. Java and node processes count only after 5 minutes (`long_running`) and stop counting when they exit, so the tag disappears at the next push while the process is down or restarting: the down incident opens without the tag, and a tag-scoped watch with a fallback ignore, or a tag-scoped agent check, retires the check. Use `pm2` or `systemd:` entries for that. The same holds for a tag set by a later tag rule that matches such a tag (`match: { tags: { tier: [app] } }` after a `runs: [java]` rule that sets `tier`), and so on down the chain. `uptight validate` warns when a tag rule, discovery rule, agent check or alert rule selects on such a tag; it does not see mutes, which live in the database.
- A failed or inactive systemd unit that systemd still lists counts, and so does a stopped pm2 app; build-tool daemons (`ignored-builtin`) never count, and a `java:` glob that matches one of them (for example `java:*GradleDaemon*`) draws a warning. A unit counts while systemd has it loaded, including inactive units loaded on demand (for example by `systemctl status`). Bare `systemd` (or `systemd:*`) matches every host that runs systemd and draws a warning; name a unit.
- `*` does not cross `/`, so match node scripts with `node:/srv/app/*` (or `node:/srv/*/server.js`), not `node:*`.
- The glob uses Go's `path.Match`, where a backslash escapes the next character, so a literal backslash in a unit name is written `\\` in the glob (for example `'systemd:systemd-fsck@dev-disk-by\\x2duuid-*.service'`, single-quoted in YAML).
- A central older than this release rejects a config with `runs` (`unknown key "runs"`).

### `uptight-agent test`

```sh
uptight-agent test [-c /etc/uptight/agent.yaml]   # discovery once: inventory table, then AWS tags and facts
uptight-agent run [-c /etc/uptight/agent.yaml]
uptight-agent version
```

`test` prints the agent id (the one central lists under `/api/v1/agents`), runs one discovery pass and prints what the agent would report (`KIND  IDENTITY  STATE  DESCRIPTION`, disks included, with no settle delay, and the `cpu`, `memory` and `io` items with state `measured` and their source, `host`, `container (cgroup v2)` or `container (cgroup v1)`, as description; it shows no live figures), the AWS tags it read, then `Facts:`, the [host facts](#agent-facts) it would report (`Facts:` now includes `ip` and `ips`). From 0.10.0 the inventory includes the `container` and `container-runtime` items, and a `Runtimes:` line says what the agent found of Docker (see [Containers](#containers)). `run` logs the agent id at start and when it enrolls. It contacts no central server and writes no state.

### Security

- The agent runs as root so it can read every process in `/proc` and run `pm2 jlist` as each pm2 daemon's user. A pm2 daemon running as root is used only when its `pm2`, that directory and `PM2_HOME` are root-owned and not group- or world-writable.
- It runs only fixed commands: `pm2 jlist`, `systemctl list-units` and `systemctl show`, and on NixOS `nix-store --query --requisites /run/current-system` (0.9.0, for [vulnerabilities](#vulnerabilities); resolved only from `/run/current-system/sw/bin` or the default Nix profile, 60s timeout). Nothing in the protocol carries a command, so central cannot make it run anything else. It also makes the tcp and http probes it is assigned.
- [Agent upgrades](#agent-upgrades): on a deb install the agent's only new action is writing a validated version string to `/var/lib/uptight-agent/upgrade/request`; it runs no new command (the deb's separate root unit does the install). Elsewhere ([signed self-update](#signed-self-update)) it downloads the ordered version and replaces its own binary only when the release's Ed25519 signature verifies with the key compiled into it; it runs no shell or installer. The only thing it executes itself is that verified file, once, as `<file> version` before the swap (to refuse a release that cannot start on the host); the new binary is then started by the service manager.
- [Vulnerability remediation](#vulnerability-remediation-fix-now) (0.10.0, off unless agent.yaml sets `remediation.enabled: true`): the agent's only action is writing validated package names and versions to `/var/lib/uptight-agent/remediate/request`; it runs no apt itself (the deb's separate root unit does, and checks everything again).
- [run_from](#running-outside-checks-from-agents-run_from) probes use the same checker code as central, run no commands, and are bound by `probes:` on every connection (each flow step and redirect included); loopback and the host's own addresses are refused unless `probes.allow_loopback: true`.
- [Run now](#test-now-and-run-now) only names checks the agent already has: the agent runs nothing new, still runs only `pm2 jlist`, `systemctl list-units` and `systemctl show`, ignores names it does not know, and pushes early at most about once a second.
- For [containers](#containers) (Linux, 0.10.0) it connects to `/var/run/docker.sock` only when the socket is owned by root, its group is root or docker, and it is not world-writable, and makes only GET requests: `/_ping`, `/version`, the container list and inspect, and past `oom` events. It drops a container's environment, command and mounts while decoding the inspect answer, so they are never kept, logged or sent, and it never changes a container. `containers.enabled: false` keeps it off the socket.
- For disks it reads `/proc/self/mountinfo` and calls `stat(2)` and `statfs(2)`, each with a timeout, only on mount points that table lists and never on automount points. It runs no `df` and reads no file below a mount point.
- For [vulnerabilities](#vulnerabilities) it reads `/var/lib/dpkg/status`, `/etc/os-release` and `/proc/sys/kernel/osrelease` as files, each size-capped; it runs no `dpkg`, `apt` or `uname`.
- For [facts](#agent-facts) it reads `/etc/os-release` (or `/usr/lib/os-release`), `/sys/class/dmi/id/*`, the container marker files and `/proc/1/environ` (only its `container=` entry), each size-capped, and calls `uname(2)`. For `ip`/`ips` it reads `/proc/net/route` and lists the network interfaces through the kernel's netlink interface (Go's `net` package). It runs no `lsb_release`, `systemd-detect-virt`, `dmidecode`, `ip`, `ifconfig` or `hostname`.
- Probes cannot reach link-local addresses (169.254.0.0/16, fe80::/10, the EC2 metadata service) unless agent.yaml sets `probes.allow_link_local: true`. `probes.allow_hosts` limits probes to listed hosts, and a `${secret:name}` is only sent to loopback or a host in `probes.secret_hosts` (otherwise the check reports unknown).
- It opens no listening port. It only pushes to central over HTTPS (`http://` needs `allow_insecure_http: true`, meant for labs).
- `${secret:name}` in agent checks is resolved on the host from `/etc/uptight/secrets.yaml` or `UPTIGHT_SECRET_<NAME>`; central never sees the value.
- When central is unreachable, results are kept in `/var/lib/uptight-agent/buffer` (up to 24h or 50 MiB, oldest dropped first) and sent later.

### Agent upgrades

> **Pro edition.** The `agent_upgrades` rings (staged rollout with canaries, windows and gates) are planned only by the Pro build. The open source build reads the rings but ignores them: every agent is in no ring, and **Upgrade now** on one agent still works.

From 0.8.0 central decides when each uptight-agent upgrades itself, ring by ring: QA first, prod later, on a schedule you set, all visible in Settings → Fleet.

**How it works.** Central decides; the order carries only a version. When an agent may upgrade, central puts `upgrade: {"version": "0.8.1"}` in its push response. How the agent installs it depends on the install: a deb install uses apt as described here; macOS, Windows, FreeBSD and Linux binary installs use [signed self-update](#signed-self-update) (0.10.0). On a deb install the agent writes `0.8.1` to `/var/lib/uptight-agent/upgrade/request` (root-only). The deb's `uptight-agent-upgrade.path` sees the file and starts `uptight-agent-upgrade.service` (root, oneshot, at most 15 minutes), which installs exactly that version from the host's own apt sources and writes `status.json`, which the agent reports on its next push. Fleet shows each server's state: a badge in the Version column (`→ 0.8.1` waiting, `upgrading to 0.8.1`, `upgrade failed`, `manual`, with the reason on hover), and a **Rollouts** panel above the table with one row per ring.

**Rings.** `agent_upgrades` lives in the config repository: defined in one file, git only (read-only in uptight-web), checked by `uptight validate`. It is an ordered list; a server belongs to the **first** ring whose `on:` matches (tags and host globs, as in `agent_checks` and discovery rules; `on:` is required, a catch-all is `on: { host: ["*"] }`). A server in no ring is never upgraded automatically.

```yaml
agent_upgrades:
  - name: qa                                  # [a-z0-9_-], unique
    on: { tags: { env: [qa] } }
    version: latest                           # required: latest or an exact x.y.z
    window: { days: [tue], at: "14:00", duration: 2h }   # optional; omitted = any time
  - name: staging
    on: { tags: { env: [stage, staging] } }
    version: latest
    after: { ring: qa, soak: 24h }            # an earlier ring; soak 0..720h
  - name: prod
    on: { tags: { env: [prod] } }
    version: 0.8.0
    after: { ring: staging, soak: 24h }
    window: { days: [wed], at: "15:00", duration: 2h, timezone: Europe/Berlin }
    canary: 1                                 # default 1; 0 = no canary
    canary_soak: 15m                          # default 15m; 0..24h
    max_parallel: 5                           # default 5; at least 1
    paused: false                             # default false
```

- **Version.** `latest` is central's own version: agents never go beyond central, and a dev-build central upgrades nobody through `latest` (the ring is inactive, `central is a dev build`). An exact `x.y.z` newer than central makes the ring inactive too (`0.9.0 is newer than central (0.8.1)`). Nothing is ever downgraded or re-installed: a server at or above the target is `current`.
- **Window.** The same shape as a maintenance `repeat` (`days`, `at`, `duration`, `timezone`; UTC by default). Requests start only inside it; an upgrade already started may finish after it closes. Fleet shows `open until 16:00 UTC`, `opens Tue 14:00 UTC` or `any time`.
- **after / soak.** Every reporting server of the earlier ring must run this ring's target (or newer) and have run it for `soak` (central's clock, from when the server first reported that version). Offline servers are skipped and listed as not counted. So are servers of the earlier ring that never upgrade by themselves (*manual*: `auto_upgrade: false`, `apt-mark hold`, a nix or docker install, an agent below 0.8.0): they are an operator's choice, not a failure, and Fleet lists them as `not counted, opted out`. A manual server that already runs the target counts like any other. With no reporting server left at all the gate stays closed (`waiting for ring qa: no agents online`, or `no agent online that upgrades itself` when every reporting one opted out). A server whose upgrade *failed* (failed, gave up, no report) still keeps the gate closed, and the reason names it (`waiting for ring qa (3 of 4 ready; not ready: qa-web-3 (gave_up))`): fix it and use Upgrade now, or retire it. An earlier ring pinned below this ring's target never opens the gate (`it targets 0.8.0, below 0.8.1`; `uptight validate` warns when both versions are exact).
- **Canary, canary_soak, max_parallel.** The first `canary` reporting servers of the ring by host (then agent ID) that can upgrade go first (servers shown *manual* are never canaries); the rest wait until every canary runs the target for `canary_soak`. A canary that is upgrading keeps its place while its agent restarts and is silent, so no second host starts in its stead. A failed canary halts the ring (`halted: canary web-01 failed: not_in_repo`) until **Upgrade now** on it or a new target. At most `max_parallel` servers of a ring are upgrading at once (`queued: max_parallel 5`).
- **Sizing.** Hosts per window ≈ `max_parallel` × window length ÷ ~2 minutes per host: a 2h window at 5 upgrades roughly 300 hosts. Raise `max_parallel` or widen the window for large rings.
- **Heartbeats.** The package (or, for a self-update, the service manager) restarts the agent. While its upgrade is pending it may be silent up to 2 minutes longer than `silent_after` before its `<host>:agent` heartbeat goes down.
- **Failures.** The outcome states are `not_in_repo` (the version is not in the host's apt sources, or for a self-update not published at the download URL), `locked` (dpkg busy, or `apt-get update` locked or timed out), `failed` (apt failed, Fleet shows the tail of its output; or the download or the swap failed), `invalid` (a bad request, one that would downgrade, or a release whose signature, version, OS or architecture does not check out), `rolled_back` (a self-updated binary that did not reach central in time, or kept failing to start, was replaced by the previous one, or the previous one runs again after it never reached central; Fleet shows *rolled back*) and `no_report` (no outcome within 15 minutes). A failed server is retried after 1h, at most 3 attempts per target, then it is `gave_up` until the target changes or someone uses **Upgrade now**. `held` (a hold set just before the order) is not a failure: the server waits and retries hourly without using up attempts. A canary that ends `locked` (another apt or dpkg run held the lock; apt on 18.04 does not wait for it) does the same instead of halting its ring (`dpkg was locked; retry after 15:50 UTC`). The unit's 15 minute limit stops only the script, never a running apt-get or dpkg (`KillMode=process`): a slow install still finishes, and the server counts as upgraded (even after `no_report`) once it reports the new version.
- **Upgrade now.** The Fleet button, or `POST /api/v1/agents/{id}/upgrade` with the admin token, upgrades one server to central's version on its next push, bypassing ring, window, gate, canary and `max_parallel`, and resets the attempt count. It is refused (409 with the reason) for a server below 0.8.0, with `auto_upgrade: false`, unsupported, held, already current, or whose last attempt at that version failed less than an hour ago (the agent itself never retries a failed version sooner). On a server that is not reporting it is accepted with a note, and fails as `no_report` if the server does not push within 15 minutes. It is audited as `agent.upgrade`.
- **Stopping it.** Per server: `auto_upgrade: false` in agent.yaml, `apt-mark hold uptight-agent`, or `systemctl disable --now uptight-agent-upgrade.path` (Fleet then shows *manual* with the reason, and the server is skipped). Per ring: `paused: true`. Everywhere: remove `agent_upgrades`.
- **Requirements.** Deb servers need the uptight apt source (a `dpkg -i` install without it ends in `not_in_repo`; the one-line installer and the Ansible play add it). Official releases publish the debs and the signed binaries before the images and the GitHub release, so central never moves before agents can follow. With your own builds and `latest` rings, publish the uptight-agent debs and the signed agent binaries (`make release-agents`) before upgrading central, or the first canary fails `not_in_repo` and halts its ring. During a rolling central upgrade `latest` follows whichever node leads, so pause rings or pin a version until every node is upgraded.
- **Discovery.** The agent never reports its own upgrade unit for discovery (it is a builtin ignore), so it is never waiting for approval or watched.
- **Supported installs.** The .deb (apt), and from 0.10.0 every other install of an agent built with a release key: macOS (launchd), Windows (the service), FreeBSD (rc.d under daemon(8)) and Linux binaries under systemd ([signed self-update](#signed-self-update)). Fleet shows *upgrades via apt* or *upgrades by signed self-update* under the version. NixOS hosts upgrade by bumping the flake input (see [Nix and NixOS](#nix-and-nixos)) or with `system.autoUpgrade` (`manual: installed by Nix: upgrade it with Nix`); Docker and Kubernetes images are rebuilt (`manual: running in a container: …`). Agents before 0.10.0 that are not deb installs show `manual: not installed from the deb (nix/docker/binary)`: replace them by hand once.
- **The API.** `GET /api/v1/agents` gives each agent `upgrade` (`ring`, `target`, `state`: `current|waiting|upgrading|failed|gave_up|disabled|unmanaged|too_old|none`, `reason`, `method`: `apt|self|""`, `last`, `requested`). `GET /api/v1/agent-upgrades` gives `central_version` and per ring its target, window, gate, canaries, halt and counts by state. The MCP tool `get_agent_upgrades` returns the same.

**What runs as root, and why it is safe (deb installs).** The agent itself runs no new command and never runs apt: it writes only a validated `x.y.z` string, newer than its own version, to a root-only file (directory 0700, file 0600, written atomically). The root unit reads and deletes that file first, then installs only `uptight-agent=<that version>` from the host's configured apt sources with apt's own signature checks (a source marked `[trusted=yes]` is not verified), with `--no-remove` so it never removes another package. Central never sends a URL, a binary, a path or a command, and never connects to agents. The unit never downgrades or re-installs, honors `apt-mark hold`, does not restart other services (`NEEDRESTART_SUSPEND=1`), and is not part of uptight-agent's lifecycle, so the package's restart of the agent cannot stop the install.

### Signed self-update

From 0.10.0 an agent that is not a deb install upgrades by replacing its own binary with a signed release, on the same orders from central (rings, **Upgrade now**) as apt installs.

**How it works.** When central orders version `x.y.z` and agent.yaml has `auto_upgrade: true` (the default):

1. The agent refuses anything but a strictly newer `x.y.z` than its own version (no downgrade, no re-install, no pre-release).
2. It downloads `<url>/x.y.z/uptight-agent-x.y.z-<os>-<arch>.sig` (at most 1 KiB) and checks it before anything else: the Ed25519 signature must verify with one of the **release keys compiled into the agent**, and the signed fields must name exactly this version, OS and architecture. `<url>` is `upgrade_url` from agent.yaml, else the URL built in: `https://downloads.uptight.io/uptight-agent` for release binaries.
3. It downloads `<url>/x.y.z/uptight-agent-x.y.z-<os>-<arch>` (`.exe` on Windows; HTTPS only unless `allow_insecure_http: true`; at most 100 MiB; 10 minute limit; redirects only to HTTPS) into a temp file next to its own executable, and its SHA-256 must equal the signed one. Only then is it made executable.
4. It runs that verified file once as `<file> selftest -c <the running agent's agent.yaml>` (directly, no shell, an empty environment, the running agent's working directory, so relative paths in agent.yaml resolve as they do for the agent, 10 second limit), and it must exit 0 and print exactly `uptight-agent x.y.z`. `selftest` is a hidden subcommand that goes through the new version's start-up as far as it can without side effects: it parses its flags, loads agent.yaml with the new version's own rules, checks the enrollment (a saved `agent.key` or a token), `ca_file` and `secrets_file` as `run` does, and builds the agent with its real dependencies, but contacts nothing and writes nothing (no state directory, agent id, buffer or log file). A signed release that cannot start on this host (built by a Go toolchain that dropped this OS version, for a newer CPU, panicking at start, stamped with another version) or that would refuse this host's agent.yaml or fail to build the agent is refused here and reported `failed`, with the new binary's own message: once in place it might die before it could roll itself back. This is the one time the agent itself executes something, and it is only the file whose signature and SHA-256 it has just checked; everything else runs through the service manager. Every release a self-updating agent can install has `selftest`: it ships in 0.10.0 with this check, and an agent only installs releases newer than itself. (`UPTIGHT_ENROLLMENT_TOKEN` and `UPTIGHT_SECRET_*` are not passed to the trial run; an agent that self-updates has enrolled, and secrets are only looked up when a check uses them.)
5. It records the swap in `<state_dir>/self-update.json` (and the state directory in `uptight-agent.self-update-state` next to the executable, so a new version that refuses agent.yaml can still find it), keeps the running binary as `uptight-agent.previous` and renames the new one into place (one atomic rename on Unix; on Windows the running `.exe` is renamed aside first, since it cannot be replaced while it runs).
6. It exits with status 75, and its service manager starts the new binary: systemd (`Restart=always`), launchd (`KeepAlive`, `SuccessfulExit: false`), daemon(8) (`-r`) or the Windows service manager (the recovery actions `uptight-agent service install` sets: the agent ends without reporting the service stopped, so they apply). Exit 78 keeps meaning "fix agent.yaml" for systemd.
7. The new binary must get a push through to central within 10 minutes of its first start, and within 3 starts. Then it deletes `.previous` and reports `ok`. Otherwise (it cannot reach central, keeps crashing after it started, or refuses the existing agent.yaml) it puts `.previous` back, reports `rolled_back` with the reason, and exits 75 again so the previous version runs. Central counts that as a failed upgrade even if it saw the new version push once. A version that failed is not retried on that host for an hour; rings retry it like any failed upgrade.

The rollback is done by the new binary itself: it covers every failure from the moment the new version has loaded agent.yaml and recorded its start (a refused agent.yaml rolls back too). What could kill it before that on every start (it does not run here, panics at start, refuses agent.yaml, cannot build the agent) is what the selftest of step 4 goes through before the swap, on this host, with this agent.yaml, as the same user and under the same service manager. **What the rollback cannot cover** is therefore narrow: a release that dies before it records its start only under conditions the trial run does not reproduce, such as the service's environment (the trial run gets an empty one), the `-log-file` it opens, a crash that depends on timing, or a host that changes between the trial run and the restart (say agent.yaml edited in between). Such a binary is not rolled back, and the service manager keeps restarting it until `uptight-agent.previous` is renamed back by hand; when the previous version starts again it reports the upgrade `rolled_back` (`x.y.z never reached central (it did not start, or exited before start-up); back on w.v.u`). With Pro rings such a canary goes silent and halts the rollout with `no_report`; with **Upgrade now** Fleet shows the upgrade failed with `no_report`. A systemd `ExecStartPre=` guard run from `.previous` would also cover these, but is not shipped: it would run on every start, and the narrow cases left do not justify it.

**Where it applies.** The agent reports `method: self` and whether it can update itself now; Fleet shows *manual* with the reason when not:

| Reason | Fix |
|---|---|
| `this build has no release key` | Install an agent built by `make release-agents` (development builds and `make build-agents` without `RELEASE_PUBKEY` never update themselves). |
| `no upgrade_url is set and this build has none built in` | Set `upgrade_url` in agent.yaml, or build with `AGENT_UPGRADE_URL`. |
| `not run by a service manager that restarts it (…)` | Run it from the shipped unit, plist, rc.d script or Windows service. On Linux only systemd is recognized (`INVOCATION_ID`); on FreeBSD daemon(8); on macOS a launchd job (a LaunchDaemon or a user LaunchAgent): its parent is launchd, it leads its own process group, launchd set `XPC_SERVICE_NAME` to its label, and `launchctl print` of that label (in the system domain for root, else the user's `gui/<uid>`, `user/<uid>` and then `system` domains) names this process as the job's `pid`. An agent started with `nohup` from a terminal that has since closed also has launchd as its parent, but not the rest, so it is refused: nothing would start it again after the update. One started that way by another launchd job inherits that job's label, but launchd names another process for it, so it is refused too. |
| `cannot write /usr/local/bin: read-only file system (…)` | The systemd unit needs `ReadWritePaths=-/usr/local/bin` (in `deploy/uptight-agent.service` from 0.10.0). |
| `installed by Nix` / `running in a container` | Upgrade with Nix, or rebuild the image. |

`uptight-agent test` prints the same (`Auto-upgrade: on, supported (signed self-update)`), except for the service manager check: run from a shell it is never under one, so it skips that check and says so on the next line. Fleet shows the running agent's own answer.

**Release keys.** Release binaries carry a list of up to three Ed25519 public keys (`dist/keys/release-ed25519.pub`: the current key first, then offline spares), and accept a release signed with any of them. The list is for a *lost or compromised* key: the next release is signed with a spare, and its list drops the bad key, so no agent needs reinstalling. A planned rotation needs no spare (release N, signed with the old key, carries a list with the new one). The private keys are held offline by the maintainer, on an encrypted volume and USB sticks: never in CI, never on a build or download server ([Releasing](#releasing)).

**Threat model.** Central chooses only *which* signed release a host runs, and only a newer one: the order is a version string, and the key that decides what is installed is compiled into the agent and never sent over the network. A compromised central, a compromised download server or mirror, or anyone on the path can at worst withhold upgrades or offer a file that is refused; they cannot make a host run anything that was not signed with the release key for that OS and architecture, and cannot downgrade it to an older signed release. So keep the release **private key offline**: on an encrypted USB stick or an offline signing host, never on central, never in CI that also publishes. Whoever holds it can update every self-updating agent. Losing it means building agents with a new key and installing them once by hand. The download URL needs no secrecy: `upgrade_url` may point at any mirror.

**Your own builds.** Official releases are built and signed as described in [Releasing](#releasing). To run agents of your own build that update themselves, with your own key and download host:

```sh
# Once, on the offline signing host: make the key pair. Keep release.key there (mode 0600).
go run ./cmd/uptight-release keygen -out /media/offline/release.key
# prints the base64 public key, for RELEASE_PUBKEY

# Every release: build every agent with the public key and the download URL compiled in,
# sign each binary (writes <binary>.sig) and check the signatures.
make release-agents RELEASE_KEY=/media/offline/release.key \
  RELEASE_PUBKEY=<base64 public key> AGENT_UPGRADE_URL=https://downloads.example.com/uptight-agent

# Check a file anywhere:
go run ./cmd/uptight-release verify -pub <base64 public key> bin/agents/uptight-agent-0.10.1-darwin-arm64
```

`sign` refuses a binary whose file name does not match its embedded OS and architecture or the version, one that is not `cmd/uptight-agent`, one built as another version (`-X main.Version`: read from the build settings when they record it, else by running `<binary> version` when it is for the signing host's OS and architecture, else at least the version string must be in it), and (with `-pub`, as `release-agents` passes it) one that was not built with that public key, since it could never update itself again.

**Hosting the files.** Official releases are at `https://downloads.uptight.io/uptight-agent/<version>/`, and mirrored on the GitHub release of the bare-version tag (so `upgrade_url: https://github.com/uptight-io/uptight/releases/download` works as a mirror). For your own builds, publish both files of every platform under one directory per version, on any static HTTPS host (S3, a web server, a GitHub release whose tag is the bare version):

```
https://downloads.example.com/uptight-agent/0.10.1/uptight-agent-0.10.1-linux-amd64
https://downloads.example.com/uptight-agent/0.10.1/uptight-agent-0.10.1-linux-amd64.sig
https://downloads.example.com/uptight-agent/0.10.1/uptight-agent-0.10.1-windows-amd64.exe
https://downloads.example.com/uptight-agent/0.10.1/uptight-agent-0.10.1-windows-amd64.exe.sig
…
```

Publish them before central moves to that version (with `latest` rings), or the first canary fails `not_in_repo`. The `.sig` file is six lines: `uptight-agent-release-v1`, the version, the OS, the architecture, the binary's SHA-256 in hex (these five lines, each ending in a newline, are exactly the signed message), then the base64 signature.

### Behind a proxy, and autoscaling

- Central accepts agent request bodies up to 10 MiB (after gzip decompression), or 14 MiB for a push that carries the package list (0.9.0), and answers within 30s; the agent waits 45s. A reverse proxy or load balancer in front of `/agent/v1/` must allow request bodies of at least 14 MiB (nginx: `client_max_body_size 14m;`, the default is 1m) and a read timeout above 45s. A 413 on a push with packages makes the agent retry without them (and try again 6 hours later). A proxy's own 400, 401 or 413 is treated as a temporary error: the agent keeps its results and its key and retries.
- On autoscaling scale-in, retire the instance's agent (`DELETE /api/v1/agents/<agent_id>`, for example from a termination lifecycle hook, with the id from `uptight-agent test` or `/api/v1/agents`). Retiring resolves its incidents and drops its checks. An agent that just disappears goes silent and its `<host>:agent` heartbeat pages after `silent_after`.

## Hosts without the agent (data sources)

Hosts that cannot run the agent (appliances, managed hosts, machines you already watch with Prometheus or Telegraf) can still get CPU, memory, IO and disk checks from a **data source**. A source's checks work like an agent's: the same names (`<host>:cpu`, `<host>:memory`, `<host>:io`, `<host>:disk:<mount>`), the same thresholds (`discovery.cpu`, `discovery.memory`, `discovery.io` and `discovery.disk`, then the source's own), incidents, alerts, mutes, the dashboard (each host is a group of its own on the By server tab) and the Servers page.

| Type | Edition | How the data arrives |
|---|---|---|
| `push` | Community and Pro | Any script, cron job or Telegraf POSTs metrics to central with the source's token. |
| `prometheus` | Pro | The leader queries Prometheus for node_exporter metrics every `interval`. |
| `influxdb` | Pro | The leader queries InfluxDB for Telegraf's `cpu`, `mem`, `disk` and `diskio` measurements every `interval`. |
| `snmp` | Pro | The leader reads each target's HOST-RESOURCES-MIB (and net-snmp's UCD-SNMP-MIB) over SNMPv2c: CPU, memory and disks. |
| `ssh` | Pro | The leader logs in to each Linux target with a key (host keys checked against `known_hosts`) and reads `/proc` and `df`. |
| `netdata` | Pro | The leader reads each target's Netdata API: CPU, memory, disk space and inodes, disk utilization. |
| `glances` | Pro | The leader reads each target's Glances REST API (v4, then v3): CPU, memory and filesystems. |

Sources live in git under the `sources:` key (any file; names are unique). The Community edition accepts `prometheus` and `influxdb` sources in config, so one config works with both editions, and shows them as not running. Settings → Data sources lists every source with its status, hosts, checks and last data, and how to send to a push source.

```yaml
sources:
  - name: telegraf                # unique; [a-z0-9][a-z0-9._-]*
    type: push
    env: prod                     # given to the source's checks
    severity: critical            # default critical, like discovered host checks
    token: ${secret:telegraf_push_token}   # at least 16 characters
    hosts: ["db-*", "nas-??"]     # optional globs; other hosts are refused
    tags: { team: data }          # added to every check (host and source are set for you)
    stale_after: 5m               # default 5m (1m to 24h)
    forget_after: 24h             # default 24h (1h to 90 days)
    cpu: { warn_pct: 80, crit_pct: 95 }
    disk: { warn_pct: 80, inode_warn_pct: 90 }
  - name: prom
    type: prometheus              # Pro
    env: prod
    url: https://prometheus.example.com
    headers: { Authorization: "Bearer ${secret:prometheus_token}" }
    interval: 1m                  # default 1m (10s to 1h)
    host_label: instance          # default instance; a :port is dropped
  - name: influx
    type: influxdb                # Pro
    env: prod
    url: https://influx.example.com:8086
    database: telegraf            # InfluxDB 2 or 3: a database mapped to the bucket (v1 API)
    headers: { Authorization: "Token ${secret:influx_token}" }
```

**Host names.** A reported host name is lower-cased, a `:port` is dropped and characters outside `[a-z0-9._-]` become `-`, so `DB-01.example.com:9100` is `db-01.example.com`. A host may feed checks from one source only; a check name an agent already uses (the same host running the agent) stays the agent's, and the source's data for it is ignored and listed under the source's conflicts. One source feeds at most 2000 hosts.

**Timings.** A reading older than the check's newest is ignored. A metric not reported for `stale_after` turns unknown, so after `fail_threshold` such results it opens a `no data:` warning. A host not reported at all for `forget_after` is forgotten: its checks are retired and their incidents resolved with "host no longer reported by its data source". Removing a source, or changing its type, retires its checks the same way. A new leader gives every source check a fresh `stale_after`.

### Push

`POST /ingest/v1/sources/<name>` on central (the server API, not uptight-web), with `Authorization: Bearer <token>`, a JSON body of at most 8 MiB (gzip allowed) and at most 2000 hosts. Percentages are 0 to 100; leave out what you do not measure (its check is left alone, never set down). `at` is optional (RFC 3339; default now; a time in the future counts as now).

```sh
curl -sS -X POST "https://central.example.com:8090/ingest/v1/sources/telegraf" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"hosts":[{"host":"db-01","cpu_pct":42.5,"memory_pct":71,"memory_used_bytes":6012954214,"memory_total_bytes":8589934592,
       "io_pct":3,"io_device":"nvme0n1","disks":[{"mount":"/","used_pct":64,"inodes_used_pct":3,"size_bytes":107374182400}]}]}'
```

The answer is `{"checks": <results taken>, "rejected": [{"host", "problems"}]}`: 200 when anything was taken, 400 when nothing was (a malformed body, or every host refused), 401 for an unknown source or a wrong token (alike, so names do not leak), 503 while the leader is starting. A host with a problem (no usable name, a percentage out of range, a relative or repeated mount) is refused whole.

**Telegraf.** The same endpoint takes the JSON of Telegraf's `outputs.http` (batch format). It reads `cpu` (`cpu-total`'s `usage_idle`), `mem` (`used_percent`), `disk` (`used_percent` and inodes, pseudo filesystems such as tmpfs left out) and `diskio` (`io_time`, turned into busy % between two pushes, so IO appears from the second push), and ignores every other measurement:

```toml
[[inputs.cpu]]
  percpu = false
[[inputs.mem]]
[[inputs.disk]]
[[inputs.diskio]]

[[outputs.http]]
  url = "https://central.example.com:8090/ingest/v1/sources/telegraf"
  data_format = "json"
  json_timestamp_units = "1s"
  [outputs.http.headers]
    Authorization = "Bearer ${UPTIGHT_PUSH_TOKEN}"
    Content-Type = "application/json"
```

A proxy in front of central must pass `/ingest/v1/` and allow 8 MiB bodies. In a high availability pair, a standby forwards pushes to the leader (Pro).

### Prometheus and InfluxDB (Pro)

Only the leader polls, every `interval`, each query bounded by the interval or 30s. A failed pull is shown on the Data sources tab and logged; the source's checks then go stale as for a silent push. A pull where some queries fail still takes the rest.

The built-in Prometheus queries (instant queries on `GET /api/v1/query`) read node_exporter: CPU busy from `node_cpu_seconds_total{mode="idle"}` over 5m, memory from `MemAvailable`/`MemTotal`, IO from `node_disk_io_time_seconds_total` (the busiest disk), and disk and inodes per `mountpoint` from `node_filesystem_*` (pseudo filesystems left out). The InfluxDB queries are InfluxQL on `GET /query` over Telegraf's measurements, grouped by the `host` tag (and `path` for disks).

`queries` replaces a built-in query by metric (`cpu`, `memory`, `io`, `disk`, `inodes`). A Prometheus query must return an instant vector with one series per host (labeled `host_label`; `mountpoint` too for `disk` and `inodes`) whose value is the percentage. An InfluxDB query must group by the host tag (and `path` for `disk` and `inodes`) with the percentage as the first value column; extra columns `used` and `total` (memory and disk) and `free` (disk) are shown when present.

```yaml
    queries:
      cpu: '100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle",job="node"}[5m])))'
```

### SNMP, SSH, Netdata and Glances (Pro)

These poll a list of `targets`, one host each: a bare address (the host is named after it) or `{name, address}`. snmp and ssh addresses are `host[:port]` (161 and 22 by default), netdata and glances addresses are URLs (a Netdata parent's `/host/<child>` path works).

```yaml
sources:
  - name: network
    type: snmp
    env: prod
    community: ${secret:snmp_community}      # SNMPv2c
    targets: [core-switch.example.com, { name: nas-01, address: "10.0.0.20" }]
  - name: legacy
    type: ssh
    env: prod
    user: uptight
    private_key: ${secret:uptight_ssh_key}   # PEM, no passphrase
    known_hosts: /etc/uptight/known_hosts    # required; fill it with ssh-keyscan
    targets: ["old-db.example.com:2222"]
  - name: netdata
    type: netdata
    env: prod
    targets: [{ name: web-01, address: "http://web-01:19999" }]
  - name: lab
    type: glances
    env: lab
    targets: ["http://pi.local:61208"]
```

- **snmp**: CPU is the average `hrProcessorLoad`; disks are the `hrStorageFixedDisk` rows (Windows drives become `<host>:disk:c`); memory comes from UCD-SNMP-MIB when present, else `hrStorageRam`. No IO.
- **ssh**: one read-only command (`cat` of `/proc/stat`, `/proc/meminfo`, `/proc/diskstats`, `df -P -k`, `df -P -i`); the user needs no privileges. CPU and IO are rates from the previous poll, so they appear from the second. Linux targets only. A host key not in `known_hosts`, or a changed one, is refused.
- **netdata**: `system.cpu`, `system.ram` and `mem.available`, the `disk_space`, `disk_inodes` and `disk_util` charts, over the last minute.
- **glances**: `cpu`, `mem` and `fs`. Glances has no portable disk-busy figure, so no IO.
- Up to 16 targets are polled at once, each with its own timeout; a target that fails is only missing from that poll. Mounts of one device are watched once, and files a container runtime bind-mounts (`/etc/hosts` and the like) are skipped.

### The API

- `GET /api/v1/sources`: `{"sources": [...]}`, each with `name`, `type`, `env`, `file`, `running` (false when this edition or license cannot run it) and `not_running`, `last_data_at`, `last_error` and `last_error_at`, `hosts`, `checks`, `conflicts`, `interval_s` (pull), `stale_after_s`, `forget_after_s` and `push_path` (push).
- `GET /api/v1/sources/{name}`: `{"source", "hosts": [{"host", "checks", "last_seen", "stale"}]}`.
- A source check's row has `owner` `source`, `source` `data_source` and the tags `host` and `source`. It cannot be run with Test now: its source reports it.

## Vulnerabilities

> **Pro edition.** Vulnerability detection is not part of the open source build: there the API below answers 404, the Security page and the two vulnerability MCP tools are absent, and the `vulnerabilities` block of server.yaml is read but does nothing. Agents report their installed packages in both editions. The rest of this section describes the Pro build.

From 0.9.0 Uptight tells you which known vulnerabilities (CVEs) are in the OS packages of your servers, and which of them to act on now. The **Security** tab in uptight-web lists them, with a red badge counting the CVEs to act on; those can also alert.

### What is collected

uptight-agent 0.9.0 reads the host's installed packages at start and every `packages_interval` (default `1h`, at least `10m`):

- **Ubuntu and Debian:** `/var/lib/dpkg/status`, read as a file (no command): package, version, architecture and source package. Every package whose files are on disk counts: held packages (`apt-mark hold`), packages marked for removal but not yet removed, and packages left half-installed, unpacked or half-configured by an interrupted or failed apt run. Removed packages that left only config files do not.
- **NixOS:** the system closure from `nix-store --query --requisites /run/current-system`, the one command the agent runs for this (60s timeout, a fixed argv). Store paths are split into name and version.
- **Every OS:** the running kernel (`/proc/sys/kernel/osrelease`) and the release (`/etc/os-release`). Other systems report `unsupported` with the reason.

Each push carries a hash of the list; the list itself is sent only when it changed or central asks for it. `report_packages: false` in agent.yaml turns it off. Central stores one report per server.

### Feeds, and why these

Only the HA leader fetches, and everything is stored in the database, so followers, restarts and failovers share it. Each feed is refreshed every `refresh` (default `24h`) with conditional GETs (ETag / Last-Modified). A failed refresh keeps the previous data, records the error, shows it on the Security page and is retried after an hour.

**We recommend `vulnerabilities.refresh: 1h`.** It is cheap: an unchanged feed costs one conditional request answered `304 Not Modified`, and a changed Ubuntu zip costs its central directory (a few MB) plus the changed records only (the incremental sync below), not a new download. New CVEs then show up within the hour, and [Refresh feeds now](#refresh-feeds-now) is only needed when that is too long.

```yaml
# server.yaml
vulnerabilities:
  refresh: 1h
```

| Feed | Default URL | Used for |
|---|---|---|
| `ubuntu` | `https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip` | Canonical's Ubuntu security data, in OSV form (OSV.dev's export of Canonical's records) |
| `nvd` | `https://nvd.nist.gov/feeds/json/cve/2.0/` | NVD's JSON 2.0 data feeds, for NixOS |
| `kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | CISA's Known Exploited Vulnerabilities catalog |
| `epss` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | FIRST EPSS: the probability of exploitation in the next 30 days, shown only |

- **Ubuntu uses Canonical's data**, never NVD's version ranges: Ubuntu backports fixes into its own package versions (`1:8.9p1-3ubuntu0.10` fixes a bug NVD lists as fixed upstream in 9.8), so only Canonical's per-release fixed versions are right. They also say whether a fix needs Ubuntu Pro (ESM), and carry Ubuntu's priority (`critical`, `high`, `medium`, `low`, `negligible`). Matching uses the **source** package and the server's release; versions are compared exactly as dpkg does. Only the releases present in the fleet are stored. Central reads the zip's directory at each refresh where the zip changed and range-fetches only the changed records, so the proxy must pass HTTP range requests.
- **NixOS uses NVD**: a nix package matches a CVE when its name is the CPE product of exactly one vendor among NVD's records (or an alias names the `vendor:product`), and its version is inside a vulnerable CPE range. That is less precise than Canonical's data, so these rows are marked **NVD match**. Add aliases or ignores in server.yaml (`vulnerabilities.nixos`). NVD is fetched only while some server reports NixOS packages: all yearly files once, then the `modified` file at each refresh (a conditional GET) (a full reload when the last one is more than 7 days old).
- **KEV** marks a CVE as known exploited (with the date CISA added it and whether ransomware campaigns use it). **EPSS** is shown for context and changes nothing.
- Severity is Ubuntu's priority for Ubuntu rows, and NVD's CVSS base severity (v3.1, else v4.0) for NixOS rows.

### Refresh feeds now

After a big CVE drops you need not wait for the next scheduled refresh. On the **Security** page, the **Refresh feeds now** button next to the feed status (bottom of the page) asks the leader to refresh every feed at once. The page comes back with `Refreshing feeds. New matches appear within a few minutes.`; while a feed refreshes the footer says `Refreshing…`, and it shows `Last refreshed manually by <user> <ago>`. The button is not shown when scanning is off.

A manual refresh is the scheduled one, run early: the same conditional GETs, incremental Ubuntu sync and per-feed timeouts, NVD only while NixOS servers exist (otherwise it stays `idle`), and a changed feed recomputes the matches, the badge and the alerts exactly as a scheduled refresh does. The next scheduled refresh is counted from it, as from any refresh.

- **Coalescing.** Only one refresh runs at a time. Clicking (or calling the API) while one runs starts nothing new, however many times you click, and the page says `Feeds are already refreshing.` The feed being downloaded at that moment runs once more right after the refresh; the feeds it has not reached yet are not queued again, since it is about to fetch them.
- **Cooldown.** A feed checked less than 5 minutes ago (fetched, answered 304, or failed) is skipped, to spare upstream; if that leaves nothing to run the page says `Feeds were refreshed less than 5 minutes ago.`
- A feed no server needs (Ubuntu without Ubuntu servers, NVD without NixOS servers) stays `idle` and is skipped too; it starts nothing and is not counted as a manual refresh. When every feed is off or idle the page says `No feeds to refresh.`
- Each request is audited as `vulnerability.refresh` (target `vulnerability` / `feeds`) with the user and the feeds it queued.

From a Jenkins job, or anything else that holds the admin `api_token` (maintenance tokens get 403), call central's API directly (see [Deploy windows](#deploy-windows-jenkins) for how to reach it):

```sh
curl -sS -X POST -H "Authorization: Bearer $UPTIGHT_API_TOKEN" -H "X-Forwarded-User: jenkins" \
  -H 'Content-Type: application/json' -d '{"feeds":["ubuntu","kev"]}' \
  https://uptight.example.com/api/v1/vulnerability-feeds/refresh
# 202 {"started":true,"refreshing":["ubuntu","kev"],"skipped":[],"next_allowed_at":null}
```

- The body is optional: no body or `{"feeds":[]}` means every feed with a URL. Feed names are `ubuntu`, `nvd`, `kev` and `epss`; an unknown name is a 400.
- It answers `202 Accepted` at once and never waits for the download. `started` is false when a refresh was already running or queued (the feeds were coalesced into it) or when nothing was left to run. `refreshing` lists every feed running or queued now. A request reaching a node that just lost the leadership is dropped with that node's term (call again; the new leader serves it). `skipped` lists the feeds left out, each with `reason` `cooldown` (and its `next_allowed_at`), `off` (no URL) or `idle` (no server needs it); the top-level `next_allowed_at` is when none of them would be skipped for the cooldown.
- `X-Forwarded-User` names the user in the audit log (`api` without it). A follower forwards the call to the leader, which alone fetches.
- Follow the progress with `GET /api/v1/vulnerability-feeds` (each feed's `refresh`: `running`, `queued` or empty).

### Fix states and the running kernel

Each match (server, CVE, package) has one fix state:

- `fix_available`: a fixed version is in the normal Ubuntu archive (or, for NixOS, NVD names the version that fixes it); upgrade the package.
- `reboot_needed`: the running kernel is vulnerable, but an installed newer kernel fixes it; reboot. That kernel is either of the same kernel source at or above the fixed version, or a newer kernel of another source (a newer HWE series such as `linux-hwe-6.8` on a host running `linux-hwe-6.5`, or another flavour) whose own Canonical record for the CVE is fixed at or below its installed version. When the other source has no record for the CVE, the state stays `fix_available` (or `pro_only`, `no_fix`).
- `pro_only`: the fix is only in Ubuntu Pro (ESM).
- `no_fix`: no fix is published yet (needed, deferred or needs-triage).

**How to fix.** Each server row (in the Security list's Fix cell, and grouped by guidance on the CVE page) has a collapsed **How to fix**: what to do, the commands to run on that server, notes, and whether it needs a reboot. On Ubuntu it is `sudo apt-get update` and `sudo apt-get install --only-upgrade <package>`; for the running kernel, the kernel meta-package (such as `linux-image-generic` or `linux-image-generic-hwe-22.04`) and `sudo reboot`, or only the reboot when the fixed kernel is installed; on NixOS `sudo nixos-rebuild switch --upgrade` (with the flake equivalent). When no fixed version is known, or there is no fix, it says so and gives no command. It is guidance from the package data only: check it before running it on production servers.

**Only the running kernel counts.** An Ubuntu host keeps old kernels installed: kernel packages that are not the running kernel (other `linux-image-*`/`linux-modules-*`, `linux-headers-*`, `linux-libc-dev`, `linux-tools-*` and the `linux-meta` packages) are skipped, and the running kernel is matched with its own package version. FIPS, realtime and other variant kernels are not matched.

### What counts (actionable)

A CVE is **actionable** when it is in KEV (whatever its fix state), or when its severity is critical or high and a fix can be applied now (`fix_available` or `reboot_needed`). Everything else is listed but silent. The Security badge counts the distinct actionable CVEs present on at least one live (not retired, not revoked) server that has not accepted them. Settings → Fleet shows each server's actionable count, linking to its rows.

### Alerts

Alerts are off until the config repository has `vulnerability_alerts` (one file, git only, checked by `uptight validate`):

```yaml
vulnerability_alerts:
  enabled: true        # the default once the key is present; false = off
  severity: warning    # warning (default) or critical
  envs: []             # empty = every environment
```

- Central keeps one check per actionable CVE and environment, named `vuln:<env>:<CVE>` (servers without an `env` tag are env `none`), of type `vulnerability`, owner `central`, tagged `env`. Its message names the CVE, the package, the fix and the first hosts, such as `CVE-2023-4911 (high, known exploited) in libc6: fix 2.35-0ubuntu3.4 available on 3 servers: web-1, web-2, web-3`.
- It is bad while some live server in that env matches and has not accepted it, and up once none does (the package was upgraded, the risk accepted, or the server retired). `severity: warning` makes it a warning check; `critical` makes it a critical check that goes down. It is evaluated every 5 minutes and after every accept.
- The alerts go through `alert_rules`, routing, mutes, maintenance windows and [storm grouping](#storm-grouping-and-flapping) like any other check. The checks are hidden from the checks list and the dashboard (Checks → owner `security` shows them) and are never members of a service or a status page.
- A check is retired 7 days after it last matched.

Rules are additive (a check goes to every matching rule's channels), so the `default` rule and, with `severity: critical`, a pager rule such as `prod-critical` still match these checks. To keep them off the pager, route them to their own channel with `replace: true`:

```yaml
alert_rules:
  - name: vulnerabilities
    match: {type: [vulnerability]}
    channels: [security-slack]
    replace: true
```

Planned reboot windows (`reboot_needed` kernel CVEs) can be covered by an env or host-glob Accept with a short expiry.

### Accept

Accept records that a CVE is a known, accepted risk for a scope. It is a decision record, not a fix: **nothing on any server is patched or changed**.

- **Scope:** every server (`all`), one environment (`env`), or a host glob (`host`, such as `web-*`). Env and glob scopes also cover servers that join later.
- **Reason** (required, at most 500 characters) and **expiry** (required; 90 days by default, at most 365). The user who accepted it is recorded, and it is audited (`vulnerability.accept`, and `vulnerability.unaccept` on removal).
- Accepted servers leave the badge and stop holding the CVE's alert open; once no un-accepted server in an env matches, its alert resolves. They stay listed under the **Accepted** filter with who, why and until when.
- When an acceptance expires or is removed, its servers count and alert again at the next evaluation (within 5 minutes).

In the web UI the **Accept…** link of a Security row opens the CVE page's form. Through the API (admin token; the user is taken from `X-Forwarded-User`):

```sh
curl -sS -X POST -H "Authorization: Bearer $UPTIGHT_API_TOKEN" -H "X-Forwarded-User: alice" \
  -H 'Content-Type: application/json' \
  -d '{"scope":"env","value":"prod","reason":"glibc tunables disabled by policy","expires_at":"2027-02-01T23:59:59Z"}' \
  https://uptight.example.com/api/v1/vulnerabilities/CVE-2023-4911/accepts
# 201 with the accept, including its id; remove it with:
curl -sS -X DELETE -H "Authorization: Bearer $UPTIGHT_API_TOKEN" -H "X-Forwarded-User: alice" \
  https://uptight.example.com/api/v1/vulnerabilities/CVE-2023-4911/accepts/<id>
```

**Retire terminated hosts** (for example scaled-in EC2 instances, `DELETE /api/v1/agents/<id>`): a server that only went silent still counts and keeps its alerts open (its rows read `last seen <ago>`).

### Vulnerability remediation (Fix now)

> **Pro edition.** **Fix now**, the remediation API and the automatic policy are Pro. The open source build ships the mechanism they use (the agent's `remediation` switch, its root helper and the delivery in the push), reads `vulnerability_remediation`, and never queues a remediation by itself.

From 0.10.0 Uptight can upgrade a vulnerable package for you: **Fix now** on a Security row, **Fix on all eligible servers** on a CVE, or an automatic policy. It is the first thing central asks an agent to *change*, so it is off twice by default: it needs **both** central's switch and the host's own switch.

**Central** (config repository, one file, git only, read-only in uptight-web, checked by `uptight validate`):

```yaml
vulnerability_remediation:
  enabled: true          # default false: no Fix now, and the API answers 409
  auto:                  # optional, off by default
    enabled: false
    min: kev             # kev (default): known exploited only; critical: and critical; high: and high
    envs: [staging]      # empty: every env (servers without an env tag are env none)
```

**Each host** (agent.yaml, uptight-agent 0.10.0 or later; older agents reject the key):

```yaml
remediation:
  enabled: true                      # default false
  packages: ["openssl", "libssl*"]   # optional allow-list of globs (empty: any package)
  deny: ["postgresql*", "mysql-*"]   # optional; wins over packages
  allow_kernel: false                # kernel packages (linux-*) only when true
```

**How it works.** Central sends data only: a request id and a list of `{package, version}` pairs, at most 50, each a Debian package name (`^[a-z0-9][a-z0-9+.-]+$`) and a Debian version (letters, digits and `. + ~ - :` only). The version is a floor: the host installs its apt candidate when it is newer than what is installed and at or above that version.

1. The agent refuses unless `remediation.enabled` is true and **every** package passes `packages` and `deny`, is not a kernel package (unless `allow_kernel`), is not Uptight's own, and is installed. A refusal comes back to central as `refused` with the reason per package. A host with remediation off (or unsupported) never writes anything to disk for central's orders: the refusal is kept in memory (at most 20) until central records it.
2. Otherwise it writes the request to `/var/lib/uptight-agent/remediate/request` (directory 0700, file 0600, written atomically) and runs nothing. The deb's `uptight-agent-remediate.path` sees the file and starts `uptight-agent-remediate.service` (root, oneshot, at most 1 hour), which runs `uptight-agent remediate-apply`.
3. The helper reads the request (a root-owned regular file of at most 16 KiB), records its id and deletes it, and checks everything again: the order's shape, agent.yaml's switch and lists, and each package's installed version (`dpkg-query`). It skips held packages (`apt-mark hold`) and packages already at or above their target, runs `apt-get update` (5 minutes at most), takes each package's apt candidate (`apt-cache policy`, so your pins count) and keeps it only when `dpkg --compare-versions` says it is newer than installed and at or above the target. It simulates the install and refuses the whole request when apt would remove any package, or install or upgrade a denied, kernel (without `allow_kernel`) or Uptight package as a dependency. Then it runs `apt-get install -y --only-upgrade --no-remove --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold <package>=<candidate>...` with `DEBIAN_FRONTEND=noninteractive` and `NEEDRESTART_SUSPEND=1`, and writes a result: each package's outcome, the tail of apt's output, and whether `/run/reboot-required` exists.
4. The agent reports the result on its next push; central records it, writes the audit log (`remediation.succeeded|failed|refused`) and acknowledges it. The agent reads its packages again at once, so the vulnerability's rows resolve on the next recompute.

One request runs at a time per server; the others wait in the queue. The agent also hands the helper at most one request every 5 minutes (a sooner order waits for central to send it again), and accepts none while 20 results wait for central to record them, so a central cannot make a host run apt in a loop or fill its disk. **Statuses:** `queued` → `sent` (in a push response) → `running` (the helper took it) → `succeeded`, `failed`, `refused` (by the host), or `canceled` (before it was sent). A request still queued after 24 hours (the server is offline, or its remediation is off), sent but not started after 15 minutes, or running after 2 hours fails with the reason (the leader checks every minute, whatever the switches say, and writes `remediation.expired` to the audit log); so do the open requests of a revoked or retired server, and of a server whose agent was downgraded below 0.10.0. If the host's own outcome arrives after such an expiry (it was cut off from central while apt ran), central still records it, with its reboot flag, and audits it with `"late": true`: a package change on a host is never left unrecorded. **Package outcomes:** `upgraded`, `up_to_date` (already at or above the target: nothing installed), `refused`, `held`, `not_available` (no candidate at or above the target in the host's apt sources: an unattached Ubuntu Pro host for an ESM fix, say) and `failed`. When `apt-get update` could not refresh the package lists (apt locked by apt-daily or unattended-upgrades, a mirror down), a package whose stale candidate is below the target says so (*the package lists may be stale*) instead of blaming the host's sources, and the result is marked `retryable`.

**Fix now and the API** (admin token; the user is taken from `X-Forwarded-User` and recorded as `requested_by`, and audited as `vulnerability.remediate`):

```sh
curl -sS -X POST -H "Authorization: Bearer $UPTIGHT_API_TOKEN" -H "X-Forwarded-User: alice" \
  -H 'Content-Type: application/json' -d '{"agents":["<agent id>"]}' \
  https://uptight.example.com/api/v1/vulnerabilities/CVE-2024-6387/remediate
# 202 {"queued":[{"id":17,"agent_id":"…","host":"web-1","packages":[{"name":"openssh-server","version":"1:9.6p1-3ubuntu13.3"}]}],
#      "skipped":[{"agent_id":"…","host":"web-2","reason":"remediation is off on this host: set remediation.enabled: true in agent.yaml"}]}
# Without "agents": every eligible server of the CVE.
curl -sS -H "Authorization: Bearer $UPTIGHT_API_TOKEN" 'https://uptight.example.com/api/v1/remediations?cve=CVE-2024-6387'
curl -sS -X DELETE -H "Authorization: Bearer $UPTIGHT_API_TOKEN" https://uptight.example.com/api/v1/remediations/17   # cancel a queued one
```

A server row is eligible when both switches are on, the server runs a deb install of 0.10.0 or later on Ubuntu or Debian, the row is `fix_available` or `pro_only` with a known fixed version and a valid package name, and no remediation of that CVE is open on the server. Kernel rows need `allow_kernel: true` and upgrade the installed kernel meta-package (`linux-image-<flavour>` or `linux-<flavour>`) to the fixed ABI; the server still needs a reboot, which Uptight **never** does: after the fix the row shows *reboot needed*. Rows of a server with remediation off say so (*turn it on in agent.yaml*), and so does the page when central's switch is off.

**Automatic remediation** (`auto.enabled`), evaluated with the alerts every 5 minutes on the leader, queues one request per server for its open, not accepted, `fix_available` rows at or above `min` in `envs`, under the same eligibility, with `requested_by: auto`. A CVE whose last remediation on a server failed or was refused is not retried automatically for 24 hours (Fix now still works); one that failed only because apt was locked or the package lists were stale (`retryable`) is retried after 1 hour.

**What runs as root, and why it is safe.** The agent runs no new command and never runs apt: it writes validated package names and versions to a root-only file. The root helper is the agent binary's `remediate-apply` subcommand rather than a shell script, so the request is checked by exactly the agent's code, and apt runs from an argv, never through a shell: nothing in the request is ever interpreted by a shell, and every name and version handed to apt has passed the Debian character checks. It re-reads agent.yaml itself (root-owned, not group- or world-writable, as the agent requires), never trusts the request, never downgrades or re-installs, honors `apt-mark hold`, never removes a package (`--no-remove`, and a simulation first), keeps changed configuration files, never restarts other services through needrestart, never reboots, and is not part of uptight-agent's lifecycle. Central never sends a command, a URL, a path or a repository, and never connects to agents.

**Threat model.** Someone who controls central (or its API token) can at most ask a host to upgrade packages that are already installed to newer versions from **the host's own apt sources, verified with apt's own signatures** (a source marked `[trusted=yes]` is not verified), and only on hosts whose agent.yaml allows it, within their `packages` and `deny` lists. They cannot install a new package of their choosing (only dependencies apt itself requires), remove one, downgrade one, choose a repository, run a command or reboot. An upgrade can still restart the service it belongs to (its package's own maintainer scripts do) or bring a regression in that package, so keep `deny` for packages whose upgrades you schedule, use `envs` to keep the automatic policy to the environments you choose, and `systemctl disable --now uptight-agent-remediate.path` (or `remediation.enabled: false`) stops it on a host at once.

**Limits.** Debian and Ubuntu deb installs only; on macOS, Windows, FreeBSD, NixOS, Docker images and plain binaries the agent reports remediation unsupported with the reason. Services keep running the old library until restarted (`needrestart` lists them). Kernel fixes take effect only after a reboot you schedule.

### The API

- `GET /api/v1/vulnerabilities`: one item per CVE (title, severity, KEV, EPSS, packages, fix states, fixed versions, servers by env, accepted servers, the first server rows), with filters `kev`, `severity`, `fix`, `env`, `agent`, `accepted` (`0` default, `1` accepted only, `all`), `actionable`, `q`, `limit`, `offset`, plus `summary` (the four card counts and servers scanned by OS) and `feeds`.
- `GET /api/v1/vulnerabilities/{cve}`: the description, Ubuntu priority and NVD severity, sources, every server row (installed, fixed, fix state, running kernel, `how_to_fix`), the accepts and the alert checks. Every row, here, in the list and per agent, has `how_to_fix`: `summary`, `commands` (in order; empty when there is no safe command or no known fixed version), `notes` and `needs_reboot`.
- `POST /api/v1/vulnerabilities/{cve}/accepts`, `DELETE /api/v1/vulnerabilities/{cve}/accepts/{id}`.
- `GET /api/v1/agents/{id}/vulnerabilities`; `GET /api/v1/vulnerability-feeds` (per feed: status, error, fetched and checked times, record count, next refresh, `refresh` (`running`, `queued` or empty) and `last_manual`, the newest manual refresh that queued it: `at`, `by`, `feeds`). The list's top level also has `refreshing` and the newest `last_manual`.
- `POST /api/v1/vulnerability-feeds/refresh` (optional `{"feeds":[...]}`; 202; see [Refresh feeds now](#refresh-feeds-now)).
- `GET /api/v1/summary` and `GET /api/v1/agents` carry the counts (`vulnerabilities`). The MCP tools `list_vulnerabilities` and `get_vulnerability` are read-only.
- `POST /api/v1/vulnerabilities/{cve}/remediate`, `GET /api/v1/remediations` (filters `agent`, `cve`, `status`, `open=1`, `limit`, `before`) and `DELETE /api/v1/remediations/{id}`: see [Vulnerability remediation](#vulnerability-remediation-fix-now). Every server row of the CVE and per-agent endpoints has `remediation`: whether Fix now is possible (`eligible`, or the `reason` it is not), the `packages` it would upgrade and the server's latest remediation of that CVE (`last`).

### Egress, proxy and storage

- Central's leader connects to `osv-vulnerabilities.storage.googleapis.com` (HTTP range requests must pass the proxy), `www.cisa.gov`, `epss.empiricalsecurity.com` (it redirects to the dated file), and `nvd.nist.gov` only when NixOS servers exist. It honors `HTTPS_PROXY` and `NO_PROXY`, and follows nothing a feed's content names.
- The first Ubuntu sync downloads about 750 MB in resumable batches; later days a few MB to about 150 MB. NVD's first load is about 250 MB.
- **A new Ubuntu release in the fleet costs one full Ubuntu re-download** (about 750 MB again, the whole zip, not just that release's records): the first server to report a release no other server runs, such as one upgraded with `do-release-upgrade` or a new interim release, makes the next refresh clear the stored record checksums and fetch every record again. Plan large upgrades accordingly; a release that leaves the fleet only deletes its rows.
- `nvd_api_key` is optional and brings nothing with the default (data feed) URLs; when set it is sent only to the host of `vulnerabilities.feeds.nvd` (nvd.nist.gov by default), and dropped on a redirect to another host (`${secret:name}` or `UPTIGHT_NVD_API_KEY`).
- Storage: about 130 MB per Ubuntu release in the fleet; 1 to 2 million NVD rows when NixOS servers exist; roughly 3,000 match rows per Ubuntu server (mostly kernel `no_fix`). Resolved matches are kept 30 days.

### Limits

- OS packages only: application dependencies (npm, pip, jars) and Docker images are not scanned.
- FIPS, realtime and other Ubuntu variant kernels are not matched; Debian packages are collected but there is no Debian feed; Livepatch is not taken into account.
- NixOS matching is by name and may miss or over-match. NVD has a large backlog of CVEs without CPE configurations, which never match, and nixpkgs often patches a CVE without changing the version, so the NVD match stays open: accept it, scoped to the NixOS env, once you know it is patched.
- On hosts attached to Ubuntu Pro, `pro_only` fixes are installable with apt, but they are never actionable, so they do not alert; check the **Pro only** chip.

## Web UI (uptight-web)

`uptight-web` (in `web/`) is a Node/Express app with its own stylesheet and no front-end framework. It has no database and no sign-in settings of its own: it reads central's `auth.mode`, `public_url` and `auth.header.*` from `GET /api/v1/auth/config` at start and every minute, and follows a change without a restart. In native mode (the default) it shows central's [built-in sign-in](#built-in-sign-in) pages, and sends central the session cookie's token with its own relay token (`UPTIGHT_WEB_TOKEN`). In header mode it has no login of its own: it trusts the identity header set by the sign-in proxy (SSO console) in front of it, and calls central's API with the relay token naming that user ([SSO console in front](#sso-console-in-front)). Central decides what each user may do ([Users and roles](#users-and-roles)). Locally, `make up` also starts it at `http://localhost:8091`, with built-in sign-in; `make web` builds it and `make web-test` runs its tests. Building needs Node 20.9+ or 22. Running the package needs only `nodejs (>= 18.19)`.

### Install

`apt install uptight-web` on Ubuntu 22.04 or 24.04 only. The package is `Architecture: all` and depends on `nodejs (>= 18.19)`. Ubuntu 24.04 ships a new enough Node; on 22.04 install Node 18.19 or later from NodeSource first (22.04's own `nodejs` is 12). Central hosts on 18.04 or 20.04 are unsupported for uptight-web: run it on a 22.04/24.04 host that can reach central's API (see "uptight-web on another host" below). The package installs the app in `/usr/share/uptight-web/`, creates the `uptight-web` user, installs `uptight-web.service` and creates `/etc/uptight/web.env` (root:uptight-web 0640).

When central runs on the same host, the token is filled in for you: an empty `UPTIGHT_WEB_TOKEN` in web.env gets central's relay token, `UPTIGHT_WEB_TOKEN` in /etc/uptight/env if set, otherwise the relay token named `web` (or the first) in `auth.web_tokens` in server.yaml. Both packages do this, so the install order does not matter. They never fill in the api_token: uptight-web only starts with a relay token, and exits with status 78 and stays stopped until it has one (`sudo uptight auth init` on central adds one). Nothing else in an existing web.env is ever changed. As root:

```sh
apt install uptight-web
#   only on another host: set UPTIGHT_API_URL and UPTIGHT_WEB_TOKEN (a relay token from central's server.yaml) in /etc/uptight/web.env
systemctl restart uptight-web
timeout 30 sh -c 'until curl -sf localhost:8091/healthz; do sleep 1; done'    # ok once central has answered (503 "starting" before)
curl -s -o /dev/null -w '%{http_code}\n' localhost:8091/   # 303 to /auth/login with built-in sign-in; 200 in header mode
journalctl -u uptight-web -o cat | grep -i 'ready\|ERROR'   # "uptight-web ready" with the mode and public_url; errors name the fix
```

At start uptight-web listens at once and shows a "starting" page (503, `Retry-After: 5`; `/healthz` answers 503 `starting`) until central answers `GET /api/v1/auth/config`. It retries 1, 2, 4, 8 and 16 seconds apart, then every 30 seconds, for as long as it takes, and logs a WARN at most every 5 minutes while central is unreachable, or an ERROR naming `UPTIGHT_WEB_TOKEN` at most once a minute while central refuses the token. Only a web.env error makes it exit 78.

**Upgrading from 0.2.** Upgrade `uptight` on central first: its restart applies the new database migrations automatically. Then set `public_url` in server.yaml to uptight-web's URL (below), restart central, and install uptight-web. uptight-web against an older central gets 404s from the new API endpoints on every page.

**Upgrade order:** upgrade central before uptight-web. An older central does not list decisions in ignored groups (the Ignored tab then has no Watch again or Un-ignore buttons, and says central may be older). Check pages then show no reason line, and their Stop monitoring button works from the older `discovered` field.

**uptight-web on another host.** The packaged server.yaml listens on `127.0.0.1:8090`, so change `listen` to an address the uptight-web host can reach, and protect that hop: the relay token, session tokens and central's answer about how to sign people in travel on it, so use a private network or put TLS in front of central's API. Set `UPTIGHT_API_URL` and `UPTIGHT_WEB_TOKEN` in its web.env (a relay token from central's server.yaml; `sudo uptight auth init` on central adds one); the postinst says so when it creates web.env on a host without central. In header mode, if the SSO console runs on another host, uptight-web must listen off loopback (`UPTIGHT_WEB_LISTEN`); then set `auth.header.proxy_addrs` in central's server.yaml to the console's address, or firewall the port, because anyone who can reach uptight-web directly can send any identity header and act as any user.

`/etc/uptight/web.env` keys. Everything about sign-in is in central's server.yaml (`auth.mode`, `public_url`, `auth.allow_http`, `auth.header.*`); uptight-web reads it from central.

| Key | Default | Meaning |
|---|---|---|
| `UPTIGHT_API_URL` | required | Central's API, for example `http://127.0.0.1:8090`. Without it uptight-web exits 78 with `UPTIGHT_API_URL is required` |
| `UPTIGHT_WEB_TOKEN` | required | uptight-web's own token, the relay token: one of central's `auth.web_tokens` (or `UPTIGHT_WEB_TOKEN` in central's /etc/uptight/env), at least 32 printable characters with no spaces. On its own it reads only the public status pages; every other call names the user |
| `UPTIGHT_WEB_LISTEN` | `127.0.0.1:8091` | Listen address of the UI, for http and [built-in https](#built-in-https) alike |
| `UPTIGHT_WEB_TLS` | `auto` | `auto`: serve https when central is native, `public_url` is https and `UPTIGHT_WEB_LISTEN` is not loopback; `on`: always; `off`: never. Anything else exits 78 |
| `UPTIGHT_WEB_TLS_CERT`, `UPTIGHT_WEB_TLS_KEY` | | Your own PEM certificate (chain) and key instead of the self-signed one; both or neither, and not with `UPTIGHT_WEB_TLS=off` (exit 78). Read at start (a bad file exits 78) and again on SIGHUP (`systemctl reload uptight-web`; a bad file then keeps the old one and logs an ERROR) |
| `UPTIGHT_WEB_STATE_DIR` | the first of `$STATE_DIRECTORY`, else `/var/lib/uptight-web` | Where the self-signed certificate is kept (`tls/` inside, 0700). The packaged unit and the NixOS module set `$STATE_DIRECTORY` |
| `UPTIGHT_WEB_TRUST_PROXY` | `loopback` | Which proxies' `X-Forwarded-For` uptight-web believes for the client address it passes to central: a hop count, or a comma list of `loopback`, `linklocal`, `uniquelocal`, addresses and CIDRs |
| `UPTIGHT_WEB_LOG_FILE` | (stdout only) | Also append log lines here; the packaged unit sets `/var/log/uptight-web/uptight-web.log` |
| `UPTIGHT_WEB_STATUS_LISTEN` | (off) | Listen address of the public status pages, for example `127.0.0.1:8092`; must differ from `UPTIGHT_WEB_LISTEN`. The only listener meant for the internet: put a TLS reverse proxy on its own hostname in front of it. It always speaks plain http |
| `UPTIGHT_WEB_DEMO` | | `1`: the read-only [public demo](#public-demo-and-website-flyio). Needs central in header mode |

No longer read, since 0.13 ([Upgrading to 0.13](#upgrading-to-013)): `UPTIGHT_WEB_PUBLIC_URL`, `UPTIGHT_WEB_ALLOW_HTTP`, `UPTIGHT_WEB_IDENTITY_HEADER`, `UPTIGHT_WEB_DEFAULT_USER`, `UPTIGHT_WEB_GROUPS_HEADER` and `UPTIGHT_WEB_AUTH=header` each log a WARN and are ignored. `UPTIGHT_WEB_PROXY_ADDRS` exits 78 (it moved to `auth.header.proxy_addrs`), and so does `UPTIGHT_API_TOKEN` without `UPTIGHT_WEB_TOKEN`; with it, it is ignored with a WARN. `UPTIGHT_WEB_AUTH=native` is a check: while central says header, uptight-web stays on its starting page and logs `web.env pins native but central's auth.mode is header`.

Set `public_url` in central's server.yaml to **uptight-web's** URL (the browser-facing URL), because alert links point at `<public_url>/checks/<name>`, which is a uptight-web page, and sign-in links and the Origin check use it too.

### Built-in https

uptight-web serves https on the port of `UPTIGHT_WEB_LISTEN` itself when central signs people in (`auth.mode: native`), `public_url` is https and uptight-web listens on an address other machines reach (`UPTIGHT_WEB_TLS=auto`). That is the LAN recipe, with no reverse proxy:

```yaml
# /etc/uptight/server.yaml
public_url: https://192.168.1.10:8091    # or a name your LAN resolves
```

```sh
# /etc/uptight/web.env
UPTIGHT_WEB_LISTEN=0.0.0.0:8091
```

Then `systemctl restart uptight uptight-web`.

- **The certificate** is self-signed (ECDSA P-256), valid 825 days, for `public_url`'s host, `localhost`, `127.0.0.1`, `::1` and the listen address when it is a specific one. uptight-web keeps it, with its key (0600), in `/var/lib/uptight-web/tls/` (0700), and makes a new one when the files are missing or damaged, when less than 30 days are left, or when `public_url`'s host changes. If it cannot save it there, it uses it from memory and logs an ERROR, and the certificate then changes on every restart.
- **Fingerprints.** uptight-web logs `tls certificate` with its `sha256` fingerprint, `not_after` and names at start and on every change: `journalctl -u uptight-web -o cat | grep sha256`. Browsers warn once about a self-signed certificate; compare the fingerprint the browser shows with the logged one before you accept it. A new certificate means one more warning, and the log says so.
- **http on the same port** is redirected (308) to the same path on `public_url`, never to the `Host` the request named; `/healthz` answers over http too. https to a uptight-web that is not serving it is closed, with a WARN at most once a minute.
- **Your own certificate:** `UPTIGHT_WEB_TLS_CERT` and `UPTIGHT_WEB_TLS_KEY` (PEM files uptight-web can read). uptight-web warns when less than 14 days are left or when the certificate does not name `public_url`'s host, and never writes these files. After a renewal, `systemctl reload uptight-web` reads them again.
- `UPTIGHT_WEB_TLS=on` serves https whatever `public_url` says; `off` never does. TLS 1.2 or later. No HSTS. Cookies follow `public_url`: `__Host-` and `Secure` when it is https. The public status listener stays plain http.

### Reverse proxies

A TLS reverse proxy in front of uptight-web (Caddy, Traefik, nginx) works as before: set `public_url` to the proxy's https address.

- **uptight-web on loopback** (the packaged default), with the proxy on the same host: nothing else to do. uptight-web speaks plain http and serves no https of its own.
- **uptight-web on another address** (a container, another host), with an https `public_url`: uptight-web then serves https itself on that port. Either proxy to `https://<uptight-web>:8091` (the self-signed certificate, or your own), or keep proxying plain http and make the proxy send `X-Forwarded-Proto: https` (Caddy and Traefik do; nginx needs `proxy_set_header X-Forwarded-Proto $scheme;`), or set `UPTIGHT_WEB_TLS=off`. A plain-http request that carries `X-Forwarded-Proto: https` is served as is.
- **A proxy that sends forwarding headers** (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, or `X-Forwarded-Proto` other than https) over plain http to a uptight-web serving https gets a 400 page, rather than a redirect loop: "uptight-web serves https on this port, but your reverse proxy speaks plain http to it: proxy to https://…, send X-Forwarded-Proto: https, or set UPTIGHT_WEB_TLS=off". uptight-web logs a WARN at most once a minute.
- Set `UPTIGHT_WEB_TRUST_PROXY` to the proxy's address when it is not on loopback, so central sees the browser's address.

### Troubleshooting uptight-web

| You see | Meaning and fix |
|---|---|
| "Uptight is starting: uptight-web is waiting for the Uptight server" (503) | uptight-web has not had an answer from central yet. Its log says why: central unreachable (check `UPTIGHT_API_URL` and that uptight runs), the relay token refused (`UPTIGHT_WEB_TOKEN` must be one of central's `auth.web_tokens`), central too old (404), or an answer it could not use, such as `UPTIGHT_WEB_AUTH=native` against a header-mode central, or `UPTIGHT_WEB_DEMO=1` against a native one. It keeps retrying: fix central and the page goes away by itself |
| A 400 page "uptight-web serves https on this port, but your reverse proxy speaks plain http to it" | See [Reverse proxies](#reverse-proxies) |
| The browser warns about the certificate | The self-signed certificate of [built-in https](#built-in-https): compare the fingerprint with `journalctl -u uptight-web -o cat \| grep sha256` |
| `central's public_url reads differently in uptight-web` (ERROR) | Central and uptight-web parse `public_url` differently: write it in plain form (lowercase host, no default port, no path) |
| uptight-web exits 78 | web.env needs editing; the log line names the variable |
| Central exits 78: `server.yaml has no auth.mode, and built-in sign-in (native, the default) needs: …` | Set `public_url`, then run `sudo uptight auth init`; or set `auth.mode: header` if a sign-in proxy signs people in ([Upgrading to 0.13](#upgrading-to-013)) |

### SSO console in front

Built-in sign-in is the default. To have your SSO console (oauth2-proxy, Pomerium, your load balancer's sign-in) sign people in instead, set `auth.mode: header` in central's server.yaml (on a package install, edit the `auth:` block the package wrote) and restart uptight; uptight-web follows within a minute. Header mode still needs uptight-web's relay token (`auth.web_tokens`); central warns at start when there is none. See [Use a sign-in proxy instead](#use-a-sign-in-proxy-instead).

```yaml
public_url: https://uptight.example.com   # the console's address: turns on the Origin check
auth:
  mode: header
  web_tokens: …                           # the relay token uptight-web sends
  header:
    identity_header: X-Forwarded-User     # the default
    groups_header: X-Forwarded-Groups     # optional
    default_user: web                     # the default
    proxy_addrs: [127.0.0.1]              # the console's addresses and CIDRs
```

In header mode uptight-web must only be reachable through the SSO console, which authenticates the user and sets the identity header (`auth.header.identity_header`, `X-Forwarded-User` by default). uptight-web sends that user to central on its own fresh API requests (it never forwards client headers). Central records each new name as a [header user](#header-users), checks every request against that user's role, and records the user on every action and in the audit log. Keep the default listen address (`127.0.0.1:8091`) and set `auth.header.proxy_addrs` to the console's address, so nothing bypasses the console. Combined mode (native sign-in plus `auth.header.enabled: true`) requires `proxy_addrs`.

In header mode without the SSO console, everyone acts as `web` (or `auth.header.default_user`), an admin until you lower its role: see [Without a sign-in proxy, everyone is admin](#without-a-sign-in-proxy-everyone-is-admin). To sign people in without a proxy, use [built-in sign-in](#built-in-sign-in), the default.

With the relay token, uptight-web also tells central the browser's address (as Express sees it under `UPTIGHT_WEB_TRUST_PROXY`) and User-Agent, and the proxy's groups header when `auth.header.groups_header` names one. Central accepts these `X-Uptight-*` headers only with the relay token. The public status listener sends the relay token naming no user, so it reads only the public status pages.

Every form carries a stateless CSRF token. Behind the console the browser's origin differs from the `Host` uptight-web sees, so set `public_url` to the console's address: a POST whose `Origin` header does not match it is then refused with 403. Since 0.13 this check is on in header mode whenever `public_url` is set.

### Pages

- **Dashboard**: an **On call now** line, summary tiles, a banner for waiting systemd units and failed or retrying deliveries, and the checks grouped By server (default), By service, By issue type or All checks. Problems sort first; healthy servers are collapsed; filters for type, tag, status and text; groups are paged for large fleets.
  - **Problems by type** (also on the Incidents page): above the checks, on every tab, one chip per check type with a down or warning check, such as `Disk 2 down · 1 warning`. A chip is red when the type has a down (or critical) check, amber when it has only warnings. Click a chip to show only that type (the other filters stay); the active chip is outlined, and clicking it again or **× all types** shows every type again. The chips count every check, whatever the filters. With no problems there are no chips.
  - **On call now** (also on the Incidents page) names who is on call for up to three rotations, such as `On call now: pushover-alice (sre-primary) · pushover-carol (db) +2 more`, where **+2 more** opens the On-call page. A rotation with nobody on call right now is left out. The line is not shown when there are no rotations, or when the on-call list cannot be loaded (the rest of the page still works).
  - **By issue type** groups the checks by their type (Disk, CPU, Memory, IO, HTTP, PM2, systemd, and so on), so you can see how many disk or pm2 problems there are across the fleet. Above the groups, a summary table lists every type with its **Down / Critical**, **Warning** and **Unknown** counts, **Hosts affected** (how many servers have a check of that type that is not up) and **Total**. It always covers every check, whatever the filters. Types with problems come first; types with none stay listed, dimmed, below them.
    - Click a column header to sort by it: **Down / Critical**, **Warning** or **Hosts affected**, or **Type** to go back to most issues first (down, warning and unknown together). The sort applies to the groups below too.
    - Every count is a link: a Down, Warning or Unknown count opens All checks filtered to that type and status (for example `/?tab=all&type=disk&status=down`), Total opens All checks of that type, and Hosts affected opens By server filtered to that type.
    - Each type's group header also says how many hosts are affected, and its rows have a **Where** column with the server.
  - The **Sort** menu also has **Most issues**, **Most critical** (most down), **Most warnings** and **Most hosts affected**. These order the groups on any grouped tab; the checks inside a group stay problems first.
  - **Hide checks** on any open group header (a server, a service, a check type, External checks or an expanded Ungrouped) collapses that group even while it has problems. The header still shows its status, its counts (such as `2 of 47 down`) and when the agent was last seen, with a **hidden** badge, so a hidden group with problems stays obvious. **Show checks** opens it again.
  - The choice is remembered per browser, in a cookie, until you show the group again. It is not shared with other users or browsers, and it survives the live refresh, filters, paging and the switch between tabs (By server, By service and By issue type have different groups, so each is hidden on its own tab).
  - Groups with problems still open by default, and healthy groups still start collapsed with **Show N checks**.
- **Inventory** (the nav item; its tabs are Servers, Disks, Java, Packages and Containers, and its addresses stay `/servers` and `/inventory/...`). **Servers** (`/servers`): every server Uptight knows, one row each: its worst status (with **silent** and **revoked** badges), host, OS and platform, kernel, IP, its checks counted by status (such as `1 of 12 down`), the actionable CVEs when the edition reports them (linking Security), when it was last seen and its agent version. Search by host, hostname or IP, filter by status (each option shows how many servers have it), and sort by clicking Status (problems first, the default), Server (by name) or Last seen (least recently seen first, to find servers that stopped reporting); 50 servers a page. A server's page (`/servers/<id>`) shows its facts (OS, kernel, platform, IP addresses), its tags, its agent id and enrollment time, its vulnerability counts (with **Open in Security** when the edition has that page), its open incidents, and every check with its status, message, 24-hour bar and since when; **Mute server** opens the mute panel for it, and **Retire** is the Fleet action (it asks first, then returns to Fleet). Today every server is an enrolled agent; a server reported by another source (a later release) shows its source as a badge and has no agent actions.
- **Disks** (Inventory → Disks, `/inventory/disks`): every disk check across the fleet, from agents (discovered disks and `agent_checks` of kind `disk`) and from [data sources](#hosts-without-the-agent-data-sources), one row each. The inventory pages share a **Servers | Disks | Java | Packages | Containers** tab row (Containers only when central supports it); the nav keeps Inventory marked. Each row shows the disk's status (a down disk reads Critical), its host (linking the server's page, with the data source as a badge), its mount (linking the check's page, with filesystem and device when reported), a used % bar colored against the disk's own thresholds, inode %, free space and size, its fill-time forecast (`full in about 3 days`, amber when critical is a week away or less; `not filling`; `–` without an estimate, hover for why; see [Fill-time forecast](#disk-space)), and its thresholds as warning/critical % (`80/90%`, with `inodes 85/95%` when those differ) with a small note saying where they come from: `built-in default`, `discovery.disk default`, `discovery rule big-disks`, `agent check data-disk` or `data source telegraf` (hover for the config file). The note is the most specific config level that sets at least one threshold; the levels below fill the rest (see [Disk space](#disk-space)). A watch decision never sets thresholds: a disk watched by decision takes the first matching watch rule's, as the agent does. Search by host or mount, filter by status (each option shows how many disks have it), and sort by clicking Used % (fullest first, the default), Forecast (the disks that reach critical soonest first, then the rest by used %), Free (least free space first), Host or Mount; 50 disks a page. A `–` means not reported yet (no measurement since central started, or a data source that sends no sizes or inodes).
- **Checks**: every check with its owner, type, env, severity and interval. A check's page shows its state, history (response-time chart, stacked HTTP phase timings and download size charts, status bar with incident markers, click a bar to filter results), recent results (with flow steps, phase timings and download size), incidents, the rules and channels its alerts go to, mutes, and Test now (outside checks) or Run now (agent checks).
- **Java** (Inventory → Java, `/inventory/java`): every Java process the agents discovered, one row per server and process: host (linking the server), process (jar or main class, with its pids), **vendor** with a small note on how it is known (**from release**: the JDK's release file; **from path**: guessed from where Java is installed; **Unknown** when neither tells), version, and whether a check watches it (linking the check, or saying it is ignored, waiting for approval or a build-tool daemon). A strip of vendor chips above the table counts the processes per vendor, most first; click one to show only that vendor, click it again (or **All**) to clear it. Filter by host prefix and search by process, vendor, version or check; 100 rows a page. See [Java vendor](#java-vendor).
- **Packages** (Inventory → Packages, `/inventory/packages`): the installed OS packages the agents report, searched by name across the fleet. Each package shows how many servers have it and which versions run where, newest first. Choose a package to see every server that has it, with version, architecture, dpkg source package and when that server's list was stored, and narrow by version or host. A coverage line says how many servers report packages and why the others don't. Each server's page has a **Packages** section with its full list, a filter, the count, how it reports (dpkg or Nix) and when the list was stored.
  - Which servers report packages: uptight-agent 0.9.0 and later on Ubuntu, Debian and their derivatives (the dpkg status file) and on NixOS (the system closure). macOS, Windows and FreeBSD don't report packages yet. `report_packages: false` in agent.yaml turns it off (the default is true). A list is capped at 20,000 packages.
  - Upgrading: **migration 00016** adds the `agent_package_items` table and the `agent_packages.items_hash` column; it copies no data and is quick. After the upgrade each central rebuilds the package rows from the stored reports in the background, starting when it starts (a few seconds on a large fleet; a read never waits for it). Until that is done the fleet search counts those servers in `coverage.building` (the page says their lists are still being indexed) and leaves out their packages, while a server's own Packages page rebuilds that server's rows before it answers.
- **Containers** (Inventory → Containers, `/inventory/containers`, 0.10.0): every Docker container the agents found on Linux hosts, one row per compose service (its replicas grouped) or standalone container (see [Containers](#containers)). The tab shows only when central lists `containers` in `GET /api/v1/cluster` `capabilities`.
  - Each row shows the check's status (or **Waiting** or **Ignored** when no check watches it), the identity with its compose project, the check's message and a link to the check, the state (running, stopped, or removed for a watched container whose containers are all gone), replicas running of total, health, the image, restarts, and whether a check watches it and why (`restart policy always or unless-stopped`, `label uptight.watch=true`, a rule, a decision). Health reads **None** for a container without a health check. Replicas, health and restarts come from the check's latest result, so they read `–` for a container no check watches, and until a watched one has a result.
  - Chips filter by state and by health. The filter form narrows by host prefix, text, compose project, image (a substring, or a pattern with `*` or `?` as in a discovery rule) and Watched (Watched, Waiting for approval, Ignored). **Group by** shows the rows by Server (the default) or by compose Project, within one page. `?server=<id>` shows one server's containers; the server page links to it.
  - **Watch** and **Ignore** decide a container on that one server. Ignoring a watched container removes its check and resolves its open incident. For every server, or by tag, use Discovered or a discovery rule. A row watched by an `agent_checks` entry has no buttons ("Set in the config").
  - A note lists the servers whose agent is too old (needs 0.10.0) and that the config would give a container check (an `agent_checks` entry of kind `container`). An older agent sends no container items, so a plain pre-0.10 agent on a Docker host is not listed; it just has no rows.
  - A container check's page (Latest tab) shows the image with its OCI version and revision, the compose project and service, replicas running, health, crash-loop runs in the last 10 minutes, an out-of-memory kill, the last recreate, the last health-check output, and a table of each container's state, health, restarts, last exit and start time. While the Docker daemon is unreachable it says "No result since …" and links `<host>:docker-daemon`. The detail is kept in central's memory, so after a central restart or failover it shows again with the next result.
  - A server's page has a **Containers** section when its agent reports Docker: the engine, its version and the `<host>:docker-daemon` check, how many containers there are and how many are watched (linking Inventory → Containers for that server), the containers it does not inventory by reason ("Not inventoried: 2 Kubernetes-managed, 1 --rm containers"), and whether containers are off (`containers.enabled: false`) or, for an older agent that the config gives a container check, that the agent needs upgrading.
- **Discovered**: items waiting for approval, the watch decisions (Watched), and the ignored items, grouped across servers. A Java item also says which Java vendors its servers run (such as `Java: Eclipse Temurin (2), Azul Zulu (1)`), linking the Java page. A discovered Java check's page names its runtime the same way (`Java runtime: Eclipse Temurin 17.0.9 (from release)`).
- **Security** (0.9.0, red badge: actionable CVEs): four cards (Known exploited (KEV); Critical / high, fix available; Fix in Ubuntu Pro only; Servers scanned by OS), filter chips (KEV, Critical, High, Medium / low, Fix available, Pro only, No fix yet, Accepted; the default is the Actionable view), an env select and search, one row per CVE with its affected servers folded below it, and the feed status. A CVE's page (`/security/<CVE>`) shows its sources (Canonical, NVD, CISA KEV, EPSS), every server row, the Accept form and the accept history. See [Vulnerabilities](#vulnerabilities).
- **Incidents**: the **On call now** line (see Dashboard); Open, Recent, All and Muted tabs; the **Problems by type** chips (see Dashboard; a chip filters the incidents to that type); filter by check, environment, severity, **Type** (one check type, such as `disk`) and **Host** (the start of the host name, any case, such as `web` for `web1` and `web2`); and **Sort** by Newest (the default), Oldest, Level (down and critical first, then warning), Duration (longest first) or Value. Value lists the open disk, cpu, memory and io incidents first, highest live used or busy % first, and adds a **Now** column with that value (such as `93% used` or `88% busy`); the other incidents follow, newest first. Newest pages with **Older** (and **Newest** to go back); the other sorts page with **First**, **Previous** and **Next**. An incident's page shows its timeline (opened, notifications and to whom, acks, resolved, storm and flapping groups) and its escalation chains (steps sent with time and channels, the next step due, or why a chain stopped).
- **On-call**: every rotation's current person (channel) and until when, the shifts of the next 4 weeks and the active and upcoming overrides, with a form to add an override and a Delete button on each.
- **Status Pages**: every public status page with a preview, its incident note (post and clear), and the editor for UI-owned pages.
- **Settings**: Alerting (the live routing explained: channels with their reach and delivery health, rules in order with how many checks each matches, things to look at such as critical checks that never page, "Who gets told?" for one check (its rules, channels, reminder and escalation steps, with each `oncall:` rotation shown as whoever is on call now, overrides included), and a rule draft that previews what it would match and gives the YAML to commit; it saves nothing), Channels (with Send test and delivery health), Alert rules, Escalations, On-call rotations, Services, Discovery rules, Tag rules, Maintenance (config windows and deploy windows, with End now and a form to start one), Fleet (hostname, OS, platform, tags, version, last seen, actionable vulnerabilities; revoke, retire, reset key), Data sources (each [data source](#hosts-without-the-agent-data-sources) with its status, hosts, checks and last data, and how to push to it), Config (live commit, last reload result, notices, cluster nodes, Reload now) and Audit.

The Dashboard, Incidents and Discovered pages refresh live by polling every 5 seconds. A refresh is skipped while the tab is hidden, a panel or modal is open, or you are editing a control on the page.

**Theme.** **System / Light / Dark** sits next to your name in the header (in the **Menu** on narrow screens, and under the sign-in card). System follows the operating system, as before. The choice is remembered per browser, in the `uptight_theme` cookie (a year), not per user. Public [status pages](#status-pages) follow it when they are served on the same host name as uptight-web (cookies ignore the port); on their own host name they follow the system setting.

**Colors.** Blue is for actions and links; green means up, amber warning, red down (or critical), violet waiting for your decision (the dashboard's **Waiting for approval** tile, the Discovered count, items waiting for approval), and cyan information.

### Check page

A **How this check works** box at the top says where the check's results come from (central, an agent, its run_from locations or a data source), how often, and after how many results in a row it opens and resolves an incident.

The **Settings** list shows the check's effective settings (interval, `Retry interval (while down)` when active, timeout, thresholds, and where they apply `Certificate warning: N days before expiry`, `Degraded when slower than: 16 s` and `Zip download: verified (must open)`), so you can see which default or override applied. The same values are `settings` in `GET /api/v1/checks/{name}` (`settings.retry_interval_ms` and `settings.max_ms` are omitted when unset; `settings.zip` is `true` when enabled and omitted otherwise). **How this check works** and **Alerting → Who gets told?** also factor in `retry_interval` when explaining `down` checks (warnings never retry).

A check's **History** tab has range links **24h · 7d · 30d · 90d**: one bucket per hour for 24h (the last 24 clock hours, the current one included) and 7d (the last 168), one per UTC day for 30d and 90d. All times are UTC. The response-time chart, HTTP phase timings and download size charts, the status bar and a disk check's usage chart line up bucket for bucket.

**Response time** (a chart above the status bar)
- Which checks get it: http, http-flow, tcp, ping, dns and cert checks (run_from checks included), agent http and tcp checks, and pm2/java/node/systemd checks that have a `health_url`. Disk checks, the agent heartbeat, Uptight's internal checks and process checks without a health URL get no chart and no latency in the summary: their latency is not a response time.
- What it draws: the average response time per bucket as a line, and the min–max band around it. A bucket without results is a gap, not a zero.
- The y axis starts at 0. Its top is a round value (1, 2, 2.5 or 5 × 10ⁿ ms) above the smaller of the largest max and 4 × the largest average (at least 10 ms), and never below the largest average. So one 17 s timeout in a day of 200 ms answers does not flatten the line: the band is clipped at the top with a small caret, the line under the chart says `max band clipped at <top>; hover shows the true max`, and the hover shows the real max.
- Incidents shade their time span behind the lines.
- Process checks are charted while their current definition has a `health_url`; hours from before it was added show process-lookup times.

**Response phases and Download size** (for checks with HTTP timing data)
- When buckets carry HTTP phase averages (`avg_dns_ms`, `avg_connect_ms`, `avg_tls_ms`, `avg_wait_ms`, `avg_download_ms` and `avg_bytes`), the History tab draws a stacked bar chart breaking each bucket's average request time into `DNS`, `connect`, `TLS`, `wait` and `download`, followed by a **Download size** line chart.
- Latest run, Recent results, flow steps, Test now and Run now show each run's phase times and size (`timing` in `GET /api/v1/checks/{name}/results` and `POST /api/v1/checks/{name}/test`).

**Status bar**
- Colors: red if any result in the bucket was down; amber (degraded) if any was warning and none was down; green if every known result was up (unknown results are listed in the hover); gray when there were no results or only unknown ones; outlined when the check was not monitored (before it was created, or after it was retired).
- Gray can also mean results that arrived late: an agent cut off from central sends its buffer later, and results more than ~3 hours late are stored but not in the hourly summary. Such a bucket's hover ends with `view raw results`, and its link shows them.
- A legend under the bar names the colors (up, degraded, down, no data / unknown, not monitored, incident).
- Each bar has a hover text, for example `Tue 2026-11-10 14:00–15:00 UTC · 58 up · 2 degraded · 0 down · avg 1.2 s · max 17.2 s` (the latency parts only for checks with a response-time chart; a day bucket reads `Tue 2026-11-10 UTC`).
- Clicking a bar opens Recent results for that hour or day, with `Showing results 2026-11-10 14:00–15:00 UTC · clear` above the list (**clear** shows all results again). Paging (older results) stays inside the window. Buckets older than raw retention (`retention.raw`, 30 days by default) do not link, and their hover ends with `results expired`. With an older central, bars do not link.
- "Degraded" is the History tab's word for warning; status badges, filters and the API still say `warning`.

**Incident markers** (in a lane above the bar, and on the chart)
- Each incident that overlaps the range is an amber or red line from when it opened to when it resolved (or to now while it is open), linking to the incident. Its color is the highest level the incident reached, so a down incident that de-escalated stays red; its title says so, for example `Incident #12 · down (now degraded) · 2026-11-10 14:03–14:41 UTC · acked by alice`.
- Incidents close to each other merge into one marker, such as `3 incidents · #12 down, #13 degraded, #15 down`, that links to the check's incident list.
- At most 24 markers are drawn (the most recent). The others are counted by `+N more incidents` in the legend, which links to `/incidents?state=all&check=<name>`.

**Summary line**, for example `99.4% up · 0.5% degraded · 0.1% down · avg 640 ms · p95 820 ms · max 17.2 s · 2 incidents · last 24h`
- Shares are of all results in the range, unknown included (`x% unknown` when there are any). Up is always shown; degraded, down, unknown and the incident count only when not zero.
- Rounding: one decimal, except `100% up` when every result was up, `>99.9%` for a share below 100% that would round to 100.0, and `<0.1%` for a non-zero share that would round to 0.0.
- avg and max come from the hourly roll-ups, like the bar.
- p95 is the 95th percentile of the latency of every raw result in the range, any status: an observed value (`percentile_disc(0.95)`), not an interpolation. It is omitted for ranges that start before raw retention (with the default 30 days: 90d), for checks without a response-time chart, and when the query takes more than 3 seconds (central logs a warning).
- avg, min, max and p95 include every result, failed ones too: a refused connection counts as its near-0 ms, a timeout as the timeout.
- incidents counts the incidents of this check opened in the range (a marker is also drawn for one opened before the range that overlaps it).
- With no results the line says `No data` (plus the incident count when incidents were opened in the range).

Upgrade note: uptight-web works with an older central, but shows no p95, no incident count and no markers, treats every empty bucket as gray, and does not link the bars.

### One owner per object

Every check, channel, alert rule, escalation, on-call rotation, service, discovery rule, tag rule, maintenance window and status page has exactly one owner:

- **git** objects are read-only in the UI. Their page says "managed in git" with the file they come from.
- **UI-owned** objects are created and edited in the UI (a YAML editor with Validate, and Test now for checks) and stored in the database. UI checks must use one of the known check types (`http`, `http-flow`, `tcp`, `ping`, `cert`, `dns`), and UI channels must use `${secret:name}` references for their URLs, tokens, passwords and headers. Each of those values must be one whole reference, so a header such as `Authorization: Bearer …` keeps the whole value, `Bearer` included, in its secret. **Export** gives the object's YAML, ready to be committed to git. Exported checks show a literal `basic_auth.password` as `'[redacted]'`; replace it with a `${secret:…}` reference before committing.
- When git gains a UI object's name, **git wins**: once that revision applies, the UI object is retired and a notice says so on the Checks and Settings pages until someone dismisses it. A git check that takes over a UI check keeps its history, state and open incident.
- Creating a UI object with a name git already uses is refused (409 `name "x" is managed in git (<file>)`).
- The name `new` is reserved for UI-created objects (`/checks/new` is the create form), so a git object named `new` cannot be opened at `/checks/new`.

`agent_checks`, `defaults` and `discovery.severity` stay git-only.

### Mutes

Mute a check, a server (its agent's checks and its `<host>:agent` heartbeat), a service or a tag selector for 1 minute to 30 days. While muted, results are stored and incidents open, escalate and resolve as usual and show in the UI, but notifications are held:

- An incident that opens while muted is **held**: nothing is sent.
- If it resolves before the mute ends, nothing is sent at all.
- When the mute ends (expiry or End mute) and the incident is still open and no other mute covers it, the held event is sent once, at the current level.
- An incident that was announced before the mute still sends `resolved` when it resolves during the mute; one that stays down through the mute gets nothing new at mute end, only its normal reminders.
- Reminders are not sent while muted; a reminder that came due during the mute is sent right after it ends.

### Maintenance windows

A maintenance window mutes the checks it targets while it is open. It is a config kind (`maintenance` in git, or created in the UI under Settings → Maintenance), one-off or repeating:

```yaml
maintenance:
  - name: db-patching                  # weekly, local time
    reason: Weekly patching
    targets:
      - service: order-processing
    repeat:
      days: [sun]                      # mon..sun; empty = every day
      at: "02:00"                      # HH:MM in timezone
      duration: 2h                     # at most 168h
      timezone: Europe/London          # IANA name; empty = UTC
  - name: dc-move                      # one-off, at most 30 days
    reason: Rack move
    targets:
      - server: "db-*"
      - tags: { dc: [east] }
    start: 2026-12-05T22:00:00Z
    end: 2026-12-06T04:00:00Z
```

- Each target sets exactly one of `check` (a glob on the check name), `server` (a glob on the check's `host` tag, unlike the server mute, which keys on the agent id), `service` or `tags` (every key must match one of its values).
- Hold and release work as for [mutes](#mutes): results are stored and incidents open as usual, nothing is sent during the window, and an incident still open when it ends is announced once.
- A repeating window opens at the stated local time on and around daylight-saving changes, and its duration is absolute. Time zones are embedded in the binary, so a host without tzdata still works.
- There are no cron or nth-weekday schedules. For monthly patching, use one-off windows.
- Settings → Maintenance lists every window with "Active until" or its next start. `GET /api/v1/maintenance` returns the same list, followed by the ad-hoc [deploy windows](#deploy-windows-jenkins) of the last 7 days.
- To hold alerts during a deploy without a config change, a deploy job (or a person in Settings) opens a [deploy window](#deploy-windows-jenkins) instead.

### Quiet after a config change

A check that a config reload adds or changes holds its alerts for 5 minutes, so a check that is wrong the moment it lands (a typo in a URL, a threshold set too tight) does not page anyone while its author is still looking at it. It works like a [mute](#mutes): results are stored and incidents open as usual, nothing is sent during the quiet, and an incident still open when it ends is announced once. A check that recovers inside the quiet never alerts.

- "Changed" means the check's own YAML or its effective settings (interval, thresholds and so on, from `defaults`, `by_type` and `overrides`) differ from the config that was live before the reload. A check edited in the UI counts too. Other checks are not quieted.
- Set the length with `config_quiet` at any level: `defaults`, `defaults.by_type`, `defaults.overrides` or on a check. It goes from `0s` (no quiet) to `1h`. Changing `config_quiet` itself does not start a quiet.
- The check page shows "Alerts held until …" while the quiet is on, and the check counts as muted on the dashboard.
- Only reloads count. Starting a server, or a standby node taking over, quiets nothing.

```yaml
defaults:
  config_quiet: 10m
  by_type:
    cert: { config_quiet: 0s }   # certificate checks alert straight away
```

### Quiet grouped resolves

When one config reload or operator action closes two or more open incidents (including storm, flapping, or service alert group incidents) that route to the same channel, Uptight batches them into one resolved summary (`RESOLVED: N incidents …`) per channel instead of sending a burst of individual resolve alerts. A channel that would receive only one resolve in the batch still gets its normal individual resolved alert.

- **What batches resolves:**
  - **Config reloads:** checks removed from config or retired, and open `disk`, `cpu`, `memory`, or `io` incidents whose latest measurement is already healthy under relaxed thresholds (higher `warn_pct`, `crit_pct`, `inode_warn_pct`, `inode_crit_pct`, or `pressure_warn_pct`, or a lower/cleared `forecast_warn_days`) in the new config.
  - **Discovery ignores:** ignoring or clicking **Stop monitoring** on a discovered item (`cause: ignore`).
  - **Agent lifecycle:** retiring (`cause: retire`) or revoking (`cause: revoke`) an agent, or removing checks from an agent's assignment (`cause: removed`).
  - **Data sources:** reloading or removing a [data source](#hosts-without-the-agent-data-sources) (`cause: source`).
- **What receivers get:** Slack, email, Pushover, and ntfy receive the summary title, up to 50 listed checks (`+N more` when larger), and a link to Incidents. Webhooks receive `"event":"resolved"` with a `quiet_resolve` object (`cause`, optional `target`, `count`, optional `reason`, and up to 50 `items` with `incident_id`, `check`, optional `type`, `env`, `severity`, and `reason`). Every affected incident's timeline and deliveries remain visible on its incident page.

### Deploy windows (Jenkins)

A deploy job can hold the alerts of a group of checks while it deploys, and announce it to Slack. It opens a maintenance window through central's API before the deploy and ends it afterwards. While the window is open, its checks are held exactly as under a [maintenance window](#maintenance-windows) or a [mute](#mutes): results are stored and incidents open, but nothing is sent, reminders wait and escalations pause. When the window ends, every covered incident still open is announced once. A window **expires on its own** at its end, so a job that dies, or a `finally` that never runs, never leaves alerts off.

These windows live in the database, not in the config, so a deploy makes no config revision. Settings → Maintenance lists them with who started them and why, and has an **End now** button and a **Start maintenance window** form for people (the actor is then the SSO user). The check page and the dashboard show a covered check as in maintenance.

**Token setup.** Give the deploy job its own scoped token in `/etc/uptight/server.yaml`:

```yaml
maintenance:
  tokens:
    - name: jenkins
      token: <at least 32 characters: od -An -N24 -tx1 /dev/urandom | tr -d ' \n'>
```

Or set `UPTIGHT_MAINTENANCE_TOKEN` in `/etc/uptight/env` (a token named `env`). Each token is at least 32 printable characters without spaces, unique, and different from `api_token`, every enrollment token and every MCP token; names are 1-64 letters, digits, `.`, `_` or `-`, and unique. Give every central node the same tokens (the leader checks them) and run `systemctl restart uptight` on each.

- A maintenance token may call only the four window routes below and `GET /api/v1/maintenance`. Every other `/api/` route answers 403 `{"error":"forbidden"}` (logged as WARN `maintenance token used outside its scope`, at most once a minute per token), and `/mcp` answers 401. The admin `api_token` can call the window routes too.
- Its name is the actor: `created_by` and `ended_by` of its windows, the audit log (`maintenance.window.create`, `maintenance.window.extend`, `maintenance.window.end`) and the Slack line. Any `X-Forwarded-User` it sends is ignored.
- It may change or end only the windows it opened: a PATCH or DELETE of another actor's window answers 403 `maintenance window #<id> was opened by <name>`. GET works on any window.

**Routing.** Jenkins calls **central's API** (the hub, port 8090 by default), never the SSO-protected uptight-web URL: the SSO console would answer with a login page. The packaged `listen: 127.0.0.1:8090` is not reachable from a Jenkins host, so pick one:

1. Let the non-SSO TLS reverse proxy that agents use for `central_url` also pass `/api/v1/maintenance` and `/api/v1/maintenance/windows*` to central.
2. Bind `listen` to an internal interface and let only the Jenkins hosts (and uptight-web) through the firewall, on a private network or behind TLS, because the bearer token travels on that hop (as in "uptight-web on another host").

In a cluster any node works: a follower forwards to the leader. A **503** (`not leader` / `not ready`) means nothing was written and is safe to retry. Do not retry a POST after a timeout or a 502 (`leader unreachable`): the window may have been created, and a retry opens a second one. Retry a DELETE on anything but 200 or 404; it is idempotent.

**Default channels.** Set the channels that hear every window in the config repository:

```yaml
maintenance_announce: [slack-deploys]
```

It is git only and may be defined in one file; each name must be a configured channel. A request's `announce` list replaces it, and is stored on the window, so its end goes to the same channels even if the config changes. `"announce": []` sends nothing for the `api_token`; a maintenance token gets 400 when a default is configured, so a leaked CI token cannot open windows silently. With no `announce` and no default, nothing is sent. Announcements go through the normal outbox (retried, shown in channel health), are never muted and never pass through alert rules.

**Choosing targets.** Targets have the same shapes as config windows: each sets exactly one of `check` (a glob on the check name), `server` (a glob on the `host` tag), `service` (a configured service) or `tags` (`{"role":"web"}` or `{"role":["web","api"]}`). Open one window per deploy, not per host, and select hosts with `server: <glob>` or `tags` rather than one target per host: 20 targets and 50 active windows are the caps, and a per-host loop that hits them deploys with alerts on. If the deploy restarts hosts, add a `server:` target: it also covers the `<host>:agent` heartbeat check, which `service: shop` does not. Set a generous duration and DELETE at the end rather than PATCHing in a loop (each PATCH is announced).

**Messages.** Each window posts up to three kinds of line (times in UTC):

```
Maintenance started: service shop — Deploy shop #482 (by jenkins) until 14:30 UTC (45m). Alerts for these checks are held.
Maintenance extended: service shop until 15:00 UTC (by jenkins)
Maintenance ended: service shop after 12m (ended early by jenkins). 2 incidents opened during the window; 1 still open and now alerting.
```

A window ended by its end time says `(expired)`. A PATCH that moves the end earlier says `Maintenance shortened`. When another mute or window still covers some of the open incidents, the end line adds `K still muted by another mute or window.` and those are not counted as alerting. Slack shows the line as plain text (a reason cannot `@channel`), Pushover sends it at low priority (-1) whatever the channel's priority, email has the subject `Maintenance <phase>: <targets>` and the line as its body, and a webhook receives the notification JSON with `"event":"maintenance"` and a `maintenance` object.

Ending a window releases every covered incident still open, so a check that is still recovering pages right after the window ends. After a successful deploy the Jenkinsfile below waits (at most 5 minutes) until `GET …/windows/{id}` reports `open_incidents: 0`.

**Limits.** A window lasts 1m to 24h, at most 24h in total including extensions; a deploy that runs longer than its duration must PATCH its window. A window has at most 20 targets and at most 50 windows are active at once (409 `too many active maintenance windows (50); end one first`). The reason is at most 500 bytes. Unknown fields, services and channels are refused with a 400 naming the field. A target that covers no live check, or every live check, is accepted with a `warnings` entry in the response, and is announced and audited like any other.

**curl.** `https://uptight-api.example.internal` stands for central's API (see Routing):

```sh
UPTIGHT=https://uptight-api.example.internal     # central's API, not uptight-web
AUTH="Authorization: Bearer $UPTIGHT_TOKEN"

# Open: 201 with id, starts_at, ends_at, covered_checks (and warnings)
curl -sS -X POST "$UPTIGHT/api/v1/maintenance/windows" -H "$AUTH" -H 'Content-Type: application/json' \
  --data '{"targets":[{"service":"shop"}],"duration":"45m","reason":"Deploy shop #482","announce":["slack-deploys"]}'

# Extend or shorten: the new end is now + duration (or "ends_at":"<RFC 3339>"), at most 24h after the start
curl -sS -X PATCH "$UPTIGHT/api/v1/maintenance/windows/17" -H "$AUTH" -H 'Content-Type: application/json' --data '{"duration":"30m"}'

# One window, with open_incidents (the unresolved incidents of the checks it covers)
curl -sS "$UPTIGHT/api/v1/maintenance/windows/17" -H "$AUTH"

# End now: 200 with the window; ending an ended window changes nothing and also answers 200
curl -sS -X DELETE "$UPTIGHT/api/v1/maintenance/windows/17" -H "$AUTH"

# Every window: config windows, then deploy windows of the last 7 days (source, created_by, active)
curl -sS "$UPTIGHT/api/v1/maintenance" -H "$AUTH" | jq '.items[] | select(.created_by=="jenkins")'
```

**Jenkinsfile.** A scripted pipeline that opens the window before the deploy and ends it in `finally`:

```groovy
// Holds Uptight alerts for service shop while it deploys, and announces it.
// Needs a Secret text credential "uptight-maintenance-token", and curl and
// jq on the agent. Declarative pipeline: put the body of node { } inside
// steps { script { ... } }.
node {
  stage('Deploy') {
    // Central's API, not the SSO-protected uptight-web URL (README "Routing").
    def uptight = 'https://uptight-api.example.internal'
    def windowId = ''
    withCredentials([string(credentialsId: 'uptight-maintenance-token', variable: 'UPTIGHT_TOKEN')]) {
      withEnv(["UPTIGHT_URL=${uptight}"]) {
        writeFile file: 'uptight-window.json', text: groovy.json.JsonOutput.toJson([
          targets : [[service: 'shop']],
          duration: '45m',
          reason  : "Deploy ${env.JOB_NAME} #${env.BUILD_NUMBER}".toString(),
        ])
        // Retried only on 503 (not leader / not ready: nothing was created).
        windowId = sh(returnStdout: true, script: '''
          set +x
          for i in 1 2 3 4 5 6; do
            code=$(curl -sS --max-time 10 -o uptight-window.out -w '%{http_code}' -X POST "$UPTIGHT_URL/api/v1/maintenance/windows" -H "Authorization: Bearer $UPTIGHT_TOKEN" -H 'Content-Type: application/json' --data @uptight-window.json) || code=000
            [ "$code" = 503 ] || break
            sleep 5
          done
          if [ "$code" = 201 ]; then
            jq -er .id uptight-window.out || cat uptight-window.out >&2
          else
            echo "WARNING: no Uptight window (HTTP $code): $(cat uptight-window.out 2>/dev/null)" >&2
          fi
        ''').trim()
        if (!windowId) {
          echo 'WARNING: deploying without a Uptight maintenance window; alerts stay on'
        }
        try {
          sh './deploy.sh'
          // Let checks the deploy interrupted recover before the window ends,
          // so they do not page right after a clean deploy (at most 5 minutes).
          if (windowId) {
            withEnv(["UPTIGHT_WINDOW=${windowId}"]) {
              sh '''
                set +x
                n=''
                for i in $(seq 1 20); do
                  n=$(curl -sS --max-time 10 "$UPTIGHT_URL/api/v1/maintenance/windows/$UPTIGHT_WINDOW" -H "Authorization: Bearer $UPTIGHT_TOKEN" | jq -r '.open_incidents // empty') || n=''
                  [ "$n" = 0 ] && exit 0
                  sleep 15
                done
                echo "WARNING: ${n:-unknown} incident(s) still open after 5 minutes; ending the window anyway"
              '''
            }
          }
        } finally {
          if (windowId) {
            withEnv(["UPTIGHT_WINDOW=${windowId}"]) {
              sh '''
                set +x
                for i in 1 2 3 4; do
                  code=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' -X DELETE "$UPTIGHT_URL/api/v1/maintenance/windows/$UPTIGHT_WINDOW" -H "Authorization: Bearer $UPTIGHT_TOKEN") || code=000
                  case $code in 200|404) exit 0;; esac
                  sleep 5
                done
                echo "WARNING: window $UPTIGHT_WINDOW not ended (HTTP $code); it expires on its own"
              '''
            }
          }
        }
      }
    }
  }
}
```

- The POST is retried only on 503, which central answers before writing anything. A timeout, a connection error or a 502 may come after the window was created, so a retry could open a second one; the job deploys without a window instead. The DELETE is idempotent, so it is retried on anything but 200 and 404, and if it still fails the window expires at its end.
- Every `sh` script is a single-quoted Groovy string, so `$UPTIGHT_TOKEN` is expanded only by the shell, never by Groovy, and `set +x` keeps it out of the trace (Jenkins also masks it). The URL and window id reach the scripts through `withEnv`.
- The POST does not pipe curl into jq, because Jenkins' `sh` has no `pipefail`: a failed POST must print its HTTP code and the hub's error, not yield an empty id.
- The deploy runs even when no window could be opened, with a warning: Uptight never blocks a deploy.
- After a failed `./deploy.sh` the window ends at once (no settle step), so the failure alerts.
- `readJSON` (Pipeline Utility Steps) can replace `jq`. The loops are plain shell (no `--retry-all-errors`), so they run on older agents too.

### Acknowledge

Acknowledging an open incident records who acked it and stops its reminders. A level change (warning → down) is still sent and keeps the ack; acknowledging stops escalation chains (see [Escalation and on-call](#escalation-and-on-call)). The first acker is kept, and there is no unacknowledge.

### Audit log

> **Team plan to view.** Every edition records audit entries; the Pro build with a Team, Business or Enterprise license shows them, to admins. Without it Settings → Audit says entries are still being recorded, and `GET /api/v1/audit` and the MCP `audit_log` tool answer 403 (`needs: audit_log`).

Settings → Audit lists every UI action and config reload with its user, time and target: acks, mutes, config creates/updates/deletes (and `config.retired_by_git`, actor `git`), tests and Run now requests (`check.test`, `check.run_now`), reloads (actor `startup`, `poll` or the user), agent revoke/retire/reset-key, discovery decisions, notice dismissals and status page notes (`status_note.post`, `status_note.clear`) and deploy windows (`maintenance.window.create`, `maintenance.window.extend`, `maintenance.window.end`; actor `expiry` when a window ran out). Reloads after a failover have actor `promotion`. From 0.11 it also has users and tokens (`user.create`, `user.role`, `user.disable`, `token.create`, `token.revoke` and the like, actor `cli:<login>` from the command line), refused requests (`authz.denied`, at most once a minute per caller and route), admin saves that send a secret somewhere new (`config.secrets_used`) and a changed `auth:` block (`auth.config_loaded`, actor `system`). The actor of a token is its owner. It is also `GET /api/v1/audit`.

### Discovered approvals

For each waiting item:

- **Watch on all** and **Ignore** are **global** decisions: they cover every server that reports the unit now and any server that reports it later.
- **Watch here** approves it on one chosen server only.
- **Watch by tag…** creates a UI-owned discovery rule for servers with the chosen tags (exportable like any UI object).

Watched, Ignored and the check page:

- **Watched** lists every watch decision (all servers, or one server by host) with a Stop button that ignores the item at the same scope: **Stop monitoring** on a per-server row, **Stop on all N servers** on an all-servers row (N is how many servers report the item now; `all servers` when central does not say). An all-servers stop there leaves servers with their own approval watching. Decisions of retired servers stay listed as `<host> (retired)` and are not counted.
- **Ignored** lists each ignore decision with **Watch again** (a watch decision at the same scope) and **Un-ignore**. Un-ignore removes the decision: systemd units go back to Waiting, and pm2, java, node and disk items are watched again by default (unless a rule or another decision decides them). Items ignored by a rule name the rule (with an edit link for UI-owned rules), and build-tool daemons say so; neither has buttons. An item with many per-server ignores shows the first 10 and a **show all** link.
- A decision beats discovery rules. So a **Watch again** on all servers also overrides rules that ignore the item; **Un-ignore**, not Watch again, returns to the rule-driven behavior.
- A check page of a discovered item says why it is watched (approved on this server or on all servers, by whom and when; a discovery rule; or by default) and has **Stop monitoring on `<host>`**, a per-server ignore for that check's server. It moves the item to Ignored on that server, removes its check and resolves its incident, and it never returns to Waiting by itself. To stop an all-servers approval, use **Stop on all N servers** in the Watched tab; `clear_server_watches` in the API also removes per-server approvals. Checks defined in config and heartbeats have no Stop button.
- Stopping monitoring sends a resolve notification for open incidents with the reason `check removed from assignment` (batched into one quiet grouped resolve per channel when two or more open incidents resolve together); the audit log names who stopped it.
- Watch again normally brings back the same check and its history; items whose names collide (two identities with the same check name) may get a new name.
- Every decision create, change and delete is in the audit log with its user (`discovery.decide`, with `previous_action`, and `discovery.undecide`).

### Status pages

> **Pro edition for more than one page.** The open source build serves the first status page of the config order (git, then UI). Further pages are listed as not served and answer 404.

A status page is a public page listing services. It is a config kind (`status_pages` in git, or created on the Status Pages page):

```yaml
status_pages:
  - name: acme                         # the public slug: /acme
    title: Example Status
    logo_url: https://example.com/logo.png   # optional, https only
    services:
      - service: customer-portal
        display: Customer Portal       # friendly name; default: the service's display
      - service: order-processing
```

- Each service shows its current state and a 90-day bar. A day's state is the worst service state of that day, computed from hourly roll-ups with the service roll-up rules. The uptime percentage counts degraded time as available. History follows today's membership: a check added to a service today contributes its whole history.
- An SRE can post one incident note per page (level `info`, `degraded` or `outage`) from the Status Pages page. A new note replaces the active one. Posting and clearing are audited (`status_note.post`, `status_note.clear`). A `degraded` or `outage` note also raises the page's overall banner to at least that level.
- The public page is served by a separate listener in uptight-web, `UPTIGHT_WEB_STATUS_LISTEN` (off when unset; `make up` uses `:8092`), at `/<name>`. It is a separate app: GET and HEAD only, no SSO identity, no internal page or asset, its own error pages, and only that page's services. Data is cached for 30s.
- Logos are loaded directly by visitors' browsers, so the logo host sees visitor IPs. Uptight does not proxy logos.
- When central's API cannot answer, the page shows the last known status (for up to 10 minutes), then a "Status temporarily unavailable" page that reloads itself every 30s. uptight-web logs `status page fetch failed` with `api_status`: `0` when central's API could not be reached at all, otherwise the API's answer (`401` a token mismatch, `503` no leader, `502` central could not reach its leader).
- The names `healthz`, `favicon.ico`, `robots.txt` and `new` are reserved: the listener answers those paths itself.
- This listener is the only part of Uptight meant for the internet. Put it behind a TLS reverse proxy on its own hostname, and never expose the internal UI the same way.

### Logs

uptight-web writes one JSON line per request (method, path without the query string, status, time and user; never header values) and per error, to stdout (`journalctl -u uptight-web`) and to `/var/log/uptight-web/uptight-web.log`, rotated daily and kept 14 (copytruncate).

### Security

Test now and Send test make central send requests: Test now of a saved check needs the responder role, and Test now of a draft and Send test need editor. Only an admin may add a `${secret:…}` reference or send one to a new host, in a save or a draft test ([Secrets and editors](#secrets-and-editors)). Responses are scrubbed of secret values, and the audit log records which secret **names** each `check.test`, `config.create` and `config.update` referenced.

Test now can also read responses from internal hosts, including cloud instance metadata at 169.254.169.254, by extracting values into later step URLs. If that matters, run central without an instance role, or block 169.254.169.254 for the uptight user (for example with an nftables `meta skuid` rule).

### Recovery: central will not start because of a UI object

UI objects are part of central's config. If startup fails with `no valid config: … ui: <kind> "<name>": …` (for example a UI check or channel references a secret that is no longer in the secrets file), either restore the missing secret in the secrets file, or retire the named row by hand:

```sql
UPDATE ui_objects SET retired_at = now(), retired_by = 'operator', retired_reason = 'deleted'
WHERE kind = '<kind>' AND name = '<name>' AND retired_at IS NULL;
```

`retired_reason` must be `deleted` or `git` (a CHECK constraint). Then restart central. There is no git-only startup mode.

A UI discovery rule's `disk:` thresholds are checked against `discovery.disk` from git, so a git change to `discovery.disk` can make such a rule invalid in the same way; fix the rule's thresholds in the UI (or retire it as above).

A tag rule that uses `runs`, left in the UI before downgrading central below this release, causes this too; retire it with `kind = 'tag_rule'`.

## Users and roles

Central records who acts, gives every user a role and checks every API call against that role. Users, roles, service accounts, API and MCP tokens and built-in sign-in are free in every edition. People sign in one of two ways: with Uptight's own [built-in sign-in](#built-in-sign-in) (`auth.mode: native`, the default from 0.13): local accounts with a password and two-factor; or through the proxy in front of uptight-web ([header mode](#sso-console-in-front)). Central's server.yaml decides; uptight-web follows it. Sign-in with your OIDC provider comes in the next release.

### Roles

Every user has one role. Each role can do everything the role before it can.

| Role | Can |
|---|---|
| `none` | Open their own account page, nothing else. For people waiting for access |
| `viewer` | See every page and table: dashboard, inventory, checks, incidents, discovered items, on-call, status pages, maintenance windows, Settings, and Security (Team). Exports work too |
| `responder` | Also acknowledge incidents, mute and end mutes, start and end maintenance windows, override on-call, Run now and Test now of a saved check, and post and clear status page notes |
| `editor` | Also change config in the UI, Test now of a draft, Send test, reload config, dismiss config notices, decide discovered items, and accept a vulnerability or refresh the vulnerability feeds (Team) |
| `admin` | Also add or move `${secret:…}` references in config ([below](#secrets-and-editors)), manage agents (Revoke, Retire, Reset key, Upgrade now), Fix now (Team), read the audit log (Team), and manage users and tokens |

Central looks up the permission each API route needs in a fixed table. A route that is not in the table is refused. uptight-web only hides the buttons a role cannot use; central decides.

Other credentials:

- **The api_token** acts as an admin, as before. With `X-Forwarded-User` it acts as that header user instead (see [Header users](#header-users)). It also links HA nodes. With built-in sign-in it opens nothing under `/api/` unless `auth.api_token_access: admin`.
- **A maintenance token** (`maintenance.tokens`) can list, open, change and end maintenance windows. Nothing else.
- **An MCP token from server.yaml** (`mcp.tokens`) can read everything a viewer reads, plus the audit log.
- **uptight-web's relay token** (`auth.web_tokens`, sent as `UPTIGHT_WEB_TOKEN`) can only read the public status pages on its own. Everything else needs the user it names.

### Header users

In header mode (`auth.mode: header` in central's server.yaml; before 0.13 also a server.yaml without `auth.mode`), uptight-web passes on the user your sign-in proxy names in `auth.header.identity_header`. Central records each new name as a user on its first request, with the role in `auth.header.default_role`. That is `admin` when you leave it unset, so an upgraded install works as before. Lower a user's role, or set the default to `viewer`, and central enforces it on the next request.

- Set `auth.header.default_role: none` so new people wait for an admin. They see a "Waiting for access" page, and Settings → Users lists them first.
- A request without the identity header acts as the default user `web` (`auth.header.default_user`). It is a user like any other: an admin until you lower it.
- The name must be exactly what the proxy sends. A name that belongs to a user who does not sign in through the proxy, such as a service account, is refused (403 `header_conflict`), and the refusal is in the audit log.
- `uptight users import-actors` lists the names in the audit log that are not users yet. With `--all` it creates them as header users, so you can set their roles before they next act.

### Without a sign-in proxy, everyone is admin

This applies to header mode only (`auth.mode: header`); built-in sign-in, the default, is not affected. In header mode without a sign-in proxy, everyone who reaches uptight-web acts as the same user, `web` (or `auth.header.default_user`), which is an admin until you lower its role. Anyone who reaches uptight-web directly can also send any identity header and act as that user.

- Central logs a warning at start when header mode has neither `auth.header.proxy_addrs` nor `public_url`.
- Admins see a banner on the dashboard and on Settings when a page was opened without the identity header, and on Settings → Users while `auth.header.proxy_addrs` is unset.
- To close it, switch to [built-in sign-in](#built-in-sign-in), which needs no proxy ([Switch an install that runs a proxy](#switch-an-install-that-runs-a-proxy)). Or put uptight-web behind a sign-in proxy, set `auth.header.proxy_addrs` to the proxy's address, make another user admin, and then lower `web` to `viewer` or `none` (Settings → Users, or `sudo uptight users set-role web viewer`).

### Built-in sign-in

From 0.12, Uptight can sign people in itself, with local accounts: a username, a password and two-factor (TOTP), or a [passkey](#passkeys). Central runs the sign-in and keeps the sessions in its database; uptight-web shows the pages. You don't need a sign-in proxy in front of uptight-web. It is free in every edition. Sign-in with your OIDC provider (Okta, Entra ID, Google, Keycloak, Authentik) comes in the next release.

From 0.12.1 the packages, the Docker quick start and the NixOS modules set it up, and from 0.13 it is also central's default for a server.yaml with no `auth.mode`. An upgrade never changes your config files.

#### New installs have it

- **Ubuntu packages:** the uptight package writes `auth.mode: native`, a generated `auth.secret_key`, the relay token and `public_url: http://localhost:8091` into server.yaml; uptight-web's web.env gets the relay token. After setting `database_url` and restarting uptight, the first admin's link is in its log: `sudo journalctl -u uptight -o cat | grep setup_url` (see [Packages and deployment](#packages-and-deployment) for the tunnel and the LAN https recipe).
- **Docker quick start:** `docker compose -f deploy/docker-compose.yaml logs uptight | grep setup_url` ([Quick start](#quick-start)).
- **NixOS:** `journalctl -u uptight -o cat | grep setup_url`, or `sudo uptight-hub users setup-link --admin <your-name>` ([Central and web on one host](#central-and-web-on-one-host)).

Open the link, choose a password and set up two-factor. The link works once, within 1 hour; if it runs out, restart uptight for a new one, or run `sudo uptight users setup-link --admin <your-name>`.

#### Switch an install that runs a proxy

An install you set to header mode keeps its proxy until you switch. Upgrade every central node and uptight-web to 0.13 first. On central, as root:

```sh
sudo uptight auth init                      # secret key + relay token, fills UPTIGHT_WEB_TOKEN in web.env
sudo uptight users setup-link --admin you   # prints https://…/auth/setup#…
```

In /etc/uptight/server.yaml (`auth init` wrote `secret_key` and `web_tokens` already, or kept the ones there):

```yaml
public_url: https://uptight.example.com
auth:
  mode: native
  secret_key: …
  web_tokens: …
```

Then `systemctl restart uptight` (uptight-web follows within a minute), open the link, choose a password and set up two-factor. Pick a name your proxy never sent: a header user cannot get a password. On NixOS, set `services.uptight.settings.auth.mode = "native"` (or remove `"header"`) and `nixos-rebuild switch`.

- **https.** `public_url` is the browser-facing address, and must be https: the session cookie is only safe over https. uptight-web can serve it itself ([Built-in https](#built-in-https)). Plain http is fine on loopback: `localhost`, any `*.localhost` name (in any case), a 127.x.x.x address written as a full dotted quad, and `[::1]`. For a homelab on plain http, set `auth.allow_http: true` in server.yaml; passwords and session cookies then cross the network unencrypted, uptight-web logs a warning, and people who can manage users see a banner on the dashboard and Settings until you move to https.
- **What refuses to start.** Central in native mode exits 78 without `public_url`, `auth.secret_key` or a relay token (`auth.web_tokens` or `UPTIGHT_WEB_TOKEN`), and lists every missing item. uptight-web exits 78 without `UPTIGHT_WEB_TOKEN`; against a central older than 0.13 it shows its starting page and logs why.
- **The api_token stops opening `/api/`** in native mode (`auth.api_token_access: off`, the default). It still links HA nodes. Move scripts to a service account's token (`sudo uptight tokens create --service ci --role responder`) before you switch, or set `auth.api_token_access: admin`.
- **People your proxy named** (header users) cannot sign in in native mode: central no longer takes `X-Forwarded-User`, and header users have no password. Give each person a local account (below). Their old user, and its audit history, stays.

#### Use a sign-in proxy instead

To keep, or move to, your SSO proxy, set it in central's server.yaml; uptight-web follows:

- **server.yaml:** `auth.mode: header`, and `auth.header.identity_header`, `default_user`, `groups_header` and `proxy_addrs` as in [SSO console in front](#sso-console-in-front). On a package install, change `mode: native` to `mode: header` in the `auth:` block the package wrote at the end; don't uncomment the template's example block, because a second `auth:` key is a YAML error. Keep the relay token: uptight-web needs it in header mode too. `public_url` is optional in header mode: set to the proxy's public URL, it turns on the Origin check.
- **NixOS:** `services.uptight.settings.auth.mode = "header"`, and `settings.auth.header.*`.

Then restart uptight. Accounts, passwords and two-factor stay in the database if you switch back later. Without a proxy in header mode everyone is admin: see [Without a sign-in proxy, everyone is admin](#without-a-sign-in-proxy-everyone-is-admin).

#### The first admin and new accounts

There is no first-run page and no "first visitor becomes admin". Two ways in:

- **The logged link.** In native mode with local accounts on, while no admin can sign in, the leader creates (or reuses) the user `admin` when it takes office and logs a one-time setup link for it at WARN: `no administrator yet: open this one-time setup link within 1h to set the first admin's password`, with `setup_url`, `username` and `expires_at`. Find it with `sudo journalctl -u uptight -o cat | grep setup_url` (or in /var/log/uptight/uptight.log, or `docker compose logs uptight`). Each restart, and each new leader, logs a fresh link and retires the old one while there is still no admin; once any other admin can sign in (made through a link, OIDC or the CLI), a logged link is refused. `auth.local.bootstrap.username` names another user; `auth.local.bootstrap.enabled: false` turns it off. With `auth.oidc[].admins` set, the first admin comes from OIDC instead. If the name is taken by a user that cannot be the first admin (a header user, disabled, not an admin, already with a password, or a service account), central logs a WARN naming the CLI below and changes nothing.
- **The CLI.** `sudo uptight users setup-link --admin <name>` on a central host creates the user as an admin if needed and prints a one-time link to set a password.

While there is no active admin, the sign-in page says where to find the link. The code in a link comes after `#`, so it never reaches a proxy's or web server's access log. The logged link is a credential until it is used or expires: anyone who can read central's log can use it (root, the `adm` and `systemd-journal` groups, which include Ubuntu's first user, readers of the 0640 log file, and anyone who can read the container's logs). If you ship logs off the host, set up the first admin before you start shipping them, or turn the logged link off. Admins must enroll two-factor either way.

To add someone, create the user on **Settings → Users**, then **Create setup link** on their page, or run `sudo uptight users create alice --role editor`, which prints the link. Send it to them. A setup link works once, within 24 hours, or 1 hour for an admin. Uptight shows it once.

#### Two-factor

- Two-factor uses TOTP codes from any authenticator app (1Password, Google Authenticator, Aegis…): scan the QR code or type the key. Set it up on your **Account** page, or at sign-in when it is required.
- `auth.local.require_totp`: `admin` (the default) requires it of admins, `all` of everyone, `none` of no one. An admin without two-factor is asked to set it up at sign-in, and gets no session until they have.
- Setting it up shows **10 recovery codes**, once. Each one works once in place of a code. Your Account page shows how many are left; **New recovery codes** there makes a new set of 10, shown once, and the old ones stop working.
- A code works once: the same code is refused a second time.
- Lost the phone and the recovery codes? An admin uses **Remove two-factor** on Settings → Users, or runs `sudo uptight users totp-reset alice`. The person sets it up again at their next sign-in if it is required.

#### Passkeys

A passkey signs you in without your password or a code: your phone, laptop, password manager or security key checks your fingerprint, face, PIN or screen lock, and proves who you are to Uptight. It is free in every edition and on by default (`auth.local.passkeys: false` turns it off).

- **Add one** on your **Account** page under **Passkeys**: **Add a passkey**, name it ("MacBook", "YubiKey") and follow your browser. You need a password on your account first, and a sign-in within the last 15 minutes (step-up). An account has at most 20 passkeys. Rename or remove them there too.
- **Sign in** with **Sign in with a passkey** on the sign-in page: no username, no password and no code. A passkey always checks your fingerprint, face or PIN, so it counts as two-factor: `require_totp` is met, and **Keep me signed in** is offered. Your password (and code) still work.
- **Step-up** can use a passkey too: the "confirm it is you" page offers it next to the password.
- **Where it works.** A passkey belongs to the address in `public_url`. It works when that address has a host name, not an IP address, over https; or on `localhost` (or a `*.localhost` name) over plain http, so the package default `http://localhost:8091`, and an `ssh -L` tunnel to it, work. It does not work on `http://127.0.0.1`, a LAN IP (`https://192.168.1.10:8091` included), or plain http on a LAN name, even with `auth.allow_http: true`, and not in header mode. Browsers require this, not Uptight. Where passkeys cannot work, Uptight hides them and central logs a WARN at start saying why.
- **With [built-in https](#built-in-https)**, use a `public_url` with a host name your LAN resolves, such as `https://uptight.lan:8091`. Chrome and Edge refuse passkeys on a page whose certificate they warned about, even after you accept it: trust uptight-web's self-signed certificate on each computer (check its fingerprint first), or give uptight-web your own (`UPTIGHT_WEB_TLS_CERT`, `UPTIGHT_WEB_TLS_KEY`).
- **Synced passkeys** (iCloud Keychain, Google Password Manager, 1Password…) are fine; the list marks them "synced". A passkey whose signature counter goes backwards may have been copied: Uptight refuses it until you remove it, and records `auth.passkey_clone_warning`.
- **Lockout.** A passkey sign-in ignores the password lockout, and a failed one never counts toward it. It counts toward the per-address limit (30 in 10 minutes) like any sign-in.
- **Removing one** ends the sessions that signed in with it (but not the one you are using).
- **After a compromise.** A password change or a reset link does **not** remove passkeys. If an account may be in the wrong hands, remove its passkeys too: the user removes them on their Account page, an admin on **Settings → Users** (the user's page), or `sudo uptight users passkey-reset alice` removes them all.
- **Lost a device?** Sign in with your password (and code) and remove that passkey. Without them, an admin removes it on Settings → Users and sends you a reset link.
- **Phishing.** Your password still signs you in, so it can still be phished; passkeys do not change that yet.
- **A break-glass session** may add a passkey, which outlives the session's 1-hour cap. It is recorded in the audit log (`auth.passkey_added` with the session's method).
- **No passkey button?** The browser needs a secure context: https, or `localhost` over http. Check that `public_url` (uptight-web reads it from central) names the address you open, with a host name rather than an IP address, that the browser did not warn about the certificate, and look for central's "passkeys are off" WARN at start.
- **"That passkey did not work"** at every try: the address in the browser must be exactly `public_url` (scheme, host and port). uptight-web opened at another address (its IP address, another name, or another port through a tunnel) cannot use passkeys; open the address in `public_url`.
- **The host name changed?** Passkeys added at the old address no longer work there: your Account page says "Registered for <old host>; remove it and add it again", and central logs at start how many passkeys belong to another address. Password sign-in still works.

#### Sessions

- A session ends after 8 hours without activity, and 24 hours after sign-in at the latest (`auth.session.idle_timeout`, `auth.session.absolute_timeout`). A page that refreshes itself in an open tab is not activity, so a forgotten tab still times out.
- **Keep me signed in on this device** makes a session that lasts 14 days without activity and 30 days at most (`auth.session.device_idle_timeout`, `device_absolute_timeout`; 0 removes the option). It is offered only after two-factor or a passkey: a password alone gets an ordinary session. Use it for phones and wall screens, with a viewer account on a wall screen.
- Changing your password or your two-factor ends your other sessions.
- A user has at most 20 sessions; a new one ends the oldest.
- **Sign out** is in the menu. Your Account page lists your sessions and ends them. Admins end someone's sessions on their page, or with `sudo uptight users revoke-sessions alice`. Disabling a user ends them at once.
- **Step-up.** Managing users or tokens, creating a token, setting up or removing your two-factor, new recovery codes, and adding or removing a passkey need a sign-in within the last 15 minutes (`auth.session.reauth_window`). Otherwise Uptight asks for your password (and code), or one of your passkeys, again, then carries on. Changing your password asks for the current one, but does not count as a fresh sign-in: a step-up right after it still asks for your code.

#### Passwords and lockout

- A password has at least 12 characters (`auth.local.password_min_length`, never below 8) and at most 1024 bytes. There are no rules about digits or symbols. Uptight refuses the 10,000 most common passwords, and your username or email address. Passwords are stored as Argon2id hashes.
- Every failed sign-in gets the same answer, "Invalid username or password": an unknown user, a wrong password, a locked or disabled account. The audit log has the real reason.
- **Account lockout:** 10 failures in 15 minutes lock the account's password sign-in for 15 minutes. Wrong two-factor codes count as failures too, at sign-in and when asked again for step-up, so codes cannot be guessed by starting sign-in over and over (`auth.local.lockout.attempts`, `window`, `duration`). An admin can **Unlock** it on Settings → Users, or run `sudo uptight users unlock alice`. A break-glass link is never locked.
- **Per address:** 30 attempts in 10 minutes from one client address; an IPv6 client counts by its /64. The leader keeps this count in memory, so it starts over after a restart or failover.
- **No "forgot password" email,** by design: whoever controls the email settings could then take over accounts. An admin creates a reset link instead.

#### Recovery

| Problem | Fix |
|---|---|
| Forgot the password | **Create password reset link** on Settings → Users, or `sudo uptight users reset-password alice`. The link works once, within 24 hours, or 1 hour for an admin. The old password works until the link is used |
| Lost the authenticator and the recovery codes | **Remove two-factor**, or `sudo uptight users totp-reset alice` |
| Lost a device with a passkey | Sign in with the password and remove it on Account; or an admin removes it on Settings → Users, or `sudo uptight users passkey-reset alice` removes them all |
| Locked after failed attempts | **Unlock**, or `sudo uptight users unlock alice`, or wait 15 minutes |
| A device may be in the wrong hands | `sudo uptight users revoke-sessions alice`, a password reset, and removing their passkeys (`sudo uptight users passkey-reset alice`): a reset does not remove them |
| No admin can sign in | `sudo uptight users break-glass <admin>` on a central host |

**Break-glass** prints a one-time sign-in link, valid 15 minutes, that signs the user in without a password or two-factor. The session lasts at most 1 hour and is never a "keep me signed in" session. It works even with `auth.local.enabled: false`, when setup and reset links and password changes are refused (400 `local_disabled`). Creating the link is audited as `auth.break_glass` and using it as `auth.break_glass_used`, and for 7 days admins see a warning on the dashboard and Settings naming who signed in that way. Like every `uptight users` command it needs root on a central host, which already holds every secret, and opens the database directly, so it works while central is stopped.

#### The secret key

`auth.secret_key` encrypts the two-factor secrets in the database. Back it up, apart from the database backup, and keep it as secret as the database password. If you lose it, nobody's two-factor works: restore the key, or run `sudo uptight users totp-reset <name>` for everyone who has two-factor, and they set it up again. To change the key, put the new one in `secret_key` and the old one in `auth.previous_secret_keys`, restart every node, run `sudo uptight auth reseal`, then remove the old key.

#### In a cluster

Every node needs the same `auth:` block, `secret_key`, relay tokens and `public_url`; Settings → Config flags a node whose auth settings differ. Sessions live in the database, so any node and any uptight-web instance serves any user, and the load balancer needs no sticky sessions. Every uptight-web reads `public_url` and the mode from central, so there is one `public_url` for all of them; give each a relay token. Only the leader logs the first admin's setup link. Node-to-node traffic carries session tokens, so keep it on a private network or TLS.

#### Audit

Sign-in is recorded in the audit log in every edition (viewing it needs Team): `auth.login`, `auth.login_failed`, `auth.lockout`, `auth.logout`, `auth.reauth`, `auth.setup_completed`, `auth.setup_link_created`, `auth.password_reset_link`, `auth.password_changed`, `auth.totp_enrolled`, `auth.totp_removed`, `auth.recovery_code_used`, `auth.recovery_codes_renewed`, `auth.passkey_added`, `auth.passkey_renamed`, `auth.passkey_removed`, `auth.passkey_clone_warning`, `auth.passkeys_reset`, `auth.break_glass`, `auth.break_glass_used`, `auth.session_revoked` and `user.unlock`. A passkey sign-in is `auth.login` with method `passkey`; a failed one is `auth.login_failed` with reason `passkey_unknown`, `passkey_invalid` or `passkey_clone`. Passwords, codes, tokens and passkey challenges are never logged.

### Users, tokens and your account in the web UI

Admins manage people on **Settings → Users**:

- Everyone who has reached Uptight through your proxy is listed, with their role and status. People waiting for access (role `none`) come first, and the tab shows how many wait.
- **Set role** gives someone a role and pins it. Pinning matters once roles come from your identity provider's groups (Team, a later release): a pinned role is left alone, and **Unpin** on the user's page hands it back.
- **Disable** locks the person out at once, even through the proxy, and stops their tokens. **Enable** brings them back with the role they had.
- You cannot change your own role or disable yourself; ask another admin. Uptight also refuses to leave no active admin.
- **Add a user or service account** creates a header user before their first visit, with the exact name your proxy sends, or a service account. A service account never signs in; it owns tokens for CI and integrations. With built-in sign-in it creates a local account.
- With [built-in sign-in](#built-in-sign-in), a user's page also has **Create setup link** (or **Create password reset link** once they have a password; shown once, valid 24 hours, 1 hour for an admin), **Remove two-factor** and **Unlock**. It lists their [passkeys](#passkeys), each with **Remove**, which ends the sessions that signed in with it; the list shows how many each user has. A reset link does not remove passkeys: after a suspected compromise, remove them too.

Admins manage tokens on **Settings → Tokens**:

- Every API and MCP token is listed, with its owner, role, expiry and last use. **Revoke** stops a token at once.
- The credentials from server.yaml (the api_token, relay tokens, `mcp.tokens` and `maintenance.tokens`) are listed by name only. Change them in server.yaml.
- **Create token** makes a token for a service account, or for yourself. An admin cannot create a token in another person's name.

Every user has an **Account** page (`/account`, Your account in the menu):

- **Profile:** your username, your role and what it lets you do.
- **Your tokens:** a personal API or MCP token for your own scripts or an AI assistant. It acts as you, with at most your role, and stops working when your account is disabled. Behind a sign-in proxy this is off unless `auth.header.tokens: true`, because a token keeps working after the proxy drops you. For CI, use a service account's token.
- **Password and two-factor** (built-in sign-in): change your password, set up or remove two-factor, see how many recovery codes are left, and get **New recovery codes** (a new set of 10, shown once; the old ones stop working). **Passkeys** lists yours, with when each was added and last used; add, rename or remove one there.
- **Sessions:** with built-in sign-in, every browser you are signed in on, with its address and last use; end one, or all but this one. Behind a sign-in proxy Uptight keeps no sessions; sign out at the proxy.

What each role sees:

- **Viewer:** every page and table, read-only.
- **Responder:** adds Acknowledge, Mute and End mute, maintenance windows, Run now, on-call overrides and status page notes.
- **Editor:** adds New, Edit and Delete for checks and Settings objects, Test now of a draft, Send test, Reload now, the Discovered decisions (Watch, Ignore, Watch by tag), and Accept and Refresh feeds on the Security page (Team).
- **Admin:** adds the Fleet actions (Upgrade now, Revoke, Reset key, Retire), Fix now (Team), the Users, Tokens and Audit tabs, and the license notices at the top of the page.

If a form is sent anyway, central refuses it and the page names the role you need: "You need the editor role to do this. Ask an admin to change your role (Settings → Users)." A disabled user sees "Your Uptight account is disabled. Ask an admin to enable it (Settings → Users)."

### Service accounts and tokens

Scripts and CI use a service account's token, not a person's.

```sh
sudo uptight tokens create --service ci --role responder --expires 90d    # prints the token once, on stdout
curl -sS -H "Authorization: Bearer upt_api_…" https://uptight-central.internal/api/v1/summary
```

- A token's role is never above its owner's role, and it acts as the lower of the two. Its owner is the user in the audit log; an `X-Forwarded-User` it sends is ignored.
- Tokens always expire: after 90 days by default, and after at most 365 days (`auth.tokens`).
- Disabling the owner stops their tokens at once.
- Uptight shows a token once and keeps only its hash. Lists show the first characters after the prefix. Tokens start with `upt_api_` (for `/api/`) or `upt_mcp_` (for `/mcp`), so secret scanners can spot a leaked one.
- A token cannot create other tokens.
- Header users own no tokens unless you set `auth.header.tokens: true`. Service accounts always can.

### From the command line

Run these on a central host as root. They read /etc/uptight/server.yaml (`-c` picks another file) and /etc/uptight/env, and open the database directly, so they work while uptight is stopped. Each change is recorded in the audit log as `cli:<your login>`. A user is named by username or id. With Docker: `docker compose -f deploy/docker-compose.yaml exec uptight uptight users list`. On NixOS, run them through `sudo uptight-hub` (for example `sudo uptight-hub users list`), which supplies the hub's server.yaml, environment and secrets and runs as user `uptight`.

| Command | What it does |
|---|---|
| `uptight users list [--role R] [--status S]` | Lists users with their role, status, sign-in methods (password, totp, passkey…) and last sign-in |
| `uptight users create alice --role editor` | Creates a header user before their first visit in header mode; in native mode a local account, and prints its setup link |
| `uptight users create ci --role responder --service` | Creates a service account. It never signs in; it only owns tokens |
| `uptight users set-role alice viewer` | Sets and pins a role |
| `uptight users disable alice` / `enable alice` | Disabling locks them out and stops their tokens at once |
| `uptight users import-actors [--all]` | Lists the names in the audit log that are not users yet; `--all` creates them as header users |
| `uptight users purge alice` | Blanks their email and display name for a privacy request. The user and the audit history stay |
| `uptight users setup-link [--admin] alice` | Prints a one-time link to set a password (1 hour for an admin, 24 hours otherwise). `--admin` creates the user as an admin if needed: the first admin |
| `uptight users reset-password alice` | Prints a one-time link to choose a new password. The old one works until the link is used |
| `uptight users totp-reset alice` | Removes their two-factor and recovery codes |
| `uptight users passkey-reset alice` | Removes all their passkeys and ends the sessions that signed in with them |
| `uptight users unlock alice` | Clears a password lockout |
| `uptight users revoke-sessions alice` | Signs them out everywhere. Their tokens keep working |
| `uptight users break-glass alice` | Prints a one-time sign-in link, valid 15 minutes, for when no admin can sign in ([Recovery](#recovery)) |
| `uptight tokens create --service ci --role responder --expires 90d` | Prints a new token once, on its own line. `--service` creates the service account if needed; `--user alice` makes a personal token instead; `--kind mcp` makes a token for `/mcp` |
| `uptight tokens list [--all]` | Each token's first characters, owner, role, expiry and last use |
| `uptight tokens revoke <id>` | Stops a token at once |
| `uptight auth init` | Adds a secret key and a relay token to server.yaml and fills `UPTIGHT_WEB_TOKEN` in web.env ([below](#uptight-webs-relay-token)) |
| `uptight auth reseal` | Re-encrypts stored secrets with a new `auth.secret_key` after a key change |

You cannot disable or demote the last active admin; make another user admin first. The links print `public_url` followed by the path and code. `uptight users invite-header` is for OIDC sign-in, which comes in the next release.

### uptight-web's relay token

uptight-web calls central with its own token, the relay token, never the api_token: from 0.13 it does not start without one, in either mode. On its own the relay token reads only the public status pages and how to sign people in (`GET /api/v1/auth/config`); every other call needs the user uptight-web names, with that user's role. So the uptight-web host, and its public status listener, hold no credential with admin rights.

New package installs get one: the uptight package writes a relay token named `web` (and, from 0.12.1, a secret key and `mode: native`) into server.yaml, and both packages fill `UPTIGHT_WEB_TOKEN` in web.env on the same host. On such an install `auth init` keeps the secret key and relay token it finds and changes nothing. For an existing install, run on central:

```sh
sudo uptight auth init
systemctl restart uptight
systemctl restart uptight-web
```

- It adds `auth.secret_key` and a relay token named `web` to the `auth:` block of server.yaml. It keeps your comments and leaves `auth.mode` as it is. Running it again changes nothing.
- On the same host it sets `UPTIGHT_WEB_TOKEN` in /etc/uptight/web.env and replaces `UPTIGHT_API_TOKEN` there. On another host, set `UPTIGHT_WEB_TOKEN` in its web.env to the token from server.yaml yourself.
- It works on a server.yaml with no `public_url` yet, and then says to set one: native mode needs it.
- A relay token is at least 32 characters and differs from the api_token and every enrollment, MCP and maintenance token. `UPTIGHT_WEB_TOKEN` in central's environment adds one more, named `env`.
- The secret key encrypts two-factor secrets for [built-in sign-in](#built-in-sign-in); header mode does not use it. Back it up ([The secret key](#the-secret-key)).

### Secrets and editors

Checks and channels can use `${secret:name}` values. An editor cannot send a secret anywhere it was not already going; that takes an admin.

Central refuses an editor's save or draft test, with 403 `{"error":"forbidden","needs_permission":"config.secrets"}`, when it would:

- add a `${secret:…}` reference;
- create a check or channel that has one;
- move a check or channel that has one to another place. A place is the scheme, host and port of a URL, the host and port of a tcp, ping, cert or dns check, the DNS resolver, or the SMTP server. For an email channel, a secret written in `from` or `to` also counts its recipients as places.

An editor can still change everything else, such as severity, interval, the URL path on the same host, or the recipients of an email channel. Deleting never needs an admin. Send test of a saved channel needs only the editor role, because it sends nothing new. The web UI keeps the editor's draft and says why. Since UI channels hold their secrets as references, an editor needs an admin to create or repoint a Slack, webhook or Pushover channel, or an email channel that logs in to its SMTP server.

Each refusal is recorded in the audit log as `authz.denied`, and each admin save that sends a secret somewhere new as `config.secrets_used`. Both list the secret names, never the values. Limits: anyone who can push to the config git repository can do what an admin can do with secrets, and editors can still create checks that probe internal hosts.

### Roles in a cluster

Every node needs the same `auth:` block, secret key and relay tokens. Each node publishes a hash of its auth settings, and Settings → Config flags the nodes whose hash differs. The hash reveals nothing without the api_token. An older node refuses a server.yaml with `auth:`, so upgrade every node first.

### Users and tokens API

Every request to `/api/` needs a credential: the api_token, a token from `uptight tokens create` or Settings → Tokens, a maintenance token, or uptight-web's relay token with the user it names. Central answers a refusal with JSON:

| Answer | Meaning |
|---|---|
| 401 `{"error":"unauthorized","reason":"no_credentials"}` | No token, or one central does not know |
| 401 `reason: user_disabled` | The user, or the owner of the token, is disabled |
| 401 `reason: login_required` | uptight-web sent its relay token but no user |
| 400 `{"error":"bad_request","reason":"relay_header_without_relay"}` | A request sent an `X-Uptight-*` header that only uptight-web may send |
| 403 `{"error":"forbidden","needs_permission":"<permission>"}` | The role lacks the permission the route needs. Ask an admin for a higher role |
| 403 `reason: header_conflict` | The proxy sent a name that belongs to a user who does not sign in through the proxy, such as a service account |
| 403 `{"error":"reauthenticate","reauth":true}` | Built-in sign-in: the session's last sign-in is older than `auth.session.reauth_window`. uptight-web asks for the password (and code) again |

Each refused permission is written to the audit log as `authz.denied`, at most once a minute per caller and route.

- `GET /api/v1/me`: the calling user (or `null`), how they authenticated, their role and their permissions. For admins (users who manage users) it also lists `break_glass`: the break-glass sign-ins of the last 7 days, `[{"username":"alice","at":"…"}]`, left out when there are none.
- `GET /api/v1/me/tokens`, `POST /api/v1/me/tokens` (`{"name":"claude","kind":"mcp","role":"viewer","expires_in_days":90}`), `DELETE /api/v1/me/tokens/{id}`: your own tokens. `kind` is `api` (the default) or `mcp`; `role` defaults to yours. The answer to a create is 201 with `{"token":"upt_mcp_…","item":{…}}`, shown this once.
- `GET /api/v1/users?status=&role=&origin=&kind=&q=`, `POST /api/v1/users` (`{"username":"alice","kind":"person","role":"viewer"}`; `kind` `service` for a service account), `GET /api/v1/users/{id}` (also answers `has_password`, `totp`, a confirmed two-factor, and `passkeys`; the list's items carry a `passkeys` count), `PUT /api/v1/users/{id}/role` (`{"role":"viewer"}`, which pins it), `POST /api/v1/users/{id}/unpin`, `POST /api/v1/users/{id}/disable`, `POST /api/v1/users/{id}/enable`: admins only.
- `GET /api/v1/tokens?owner_id=&kind=&all=1`, `POST /api/v1/tokens` (the body above plus `owner_id`, a service account or you), `DELETE /api/v1/tokens/{id}`: admins only. The list also names the server.yaml credentials, never their values.
- `GET /api/v1/me/sessions`, `DELETE /api/v1/me/sessions` (`?keep_current=1` keeps the calling session), `DELETE /api/v1/me/sessions/{id}`: your sessions. `GET /api/v1/users/{id}/sessions`, `DELETE /api/v1/users/{id}/sessions`: admins only.
- `GET /api/v1/me/credentials`: whether you have a password and two-factor, whether two-factor is required of you, `recovery_codes_left`, `passkeys_available` and your `passkeys` (`id`, `name`, `created_at`, `last_used_at`, `synced`, `backup_eligible`, `transports`, `rp_id`, `usable`, `clone_warning`).
- `POST /api/v1/me/passkeys/begin` (step-up) and `POST /api/v1/me/passkeys/finish` (`{"pending","name","credential"}`) add a passkey; `PATCH /api/v1/me/passkeys/{id}` (`{"name":"…"}`) renames one; `DELETE /api/v1/me/passkeys/{id}` (step-up) removes one and answers `{"sessions_revoked":n}`. Refusals: 409 `not_local`, `no_password`, `too_many_passkeys`, `passkey_exists`, `name_taken`; 400 `passkeys_unavailable`, `invalid_name`, `invalid_passkey`; 404 `no_passkey`.
- `DELETE /api/v1/users/{id}/passkeys/{passkey}`: admins only, step-up applies. Removes one of their passkeys and the sessions that signed in with it.
- `POST /api/v1/me/password` (`{"current_password":"…","new_password":"…"}`): changes your password and ends your other sessions. It answers a new session token but keeps the time of your last sign-in, so it is no step-up. 400 `local_disabled` when `auth.local.enabled` is false. A refused password answers 400 `{"error":"weak_password","reason":"too_short","message":"…"}` (or `common`, `same_as_username`, `same_as_email`, `too_long`).
- `POST /api/v1/me/totp` (starts two-factor setup: `{"secret","uri","qr"}`; 409 `totp_enrolled` when you have it), `POST /api/v1/me/totp/confirm` (`{"code":"123456"}`; answers the recovery codes, once, and ends your other sessions), `DELETE /api/v1/me/totp` (409 `totp_required` when the policy requires it of you), `POST /api/v1/me/totp/recovery-codes` (a new set of 10 recovery codes, `{"recovery_codes":[…]}`, shown once; the old ones stop working; 409 `no_totp` without two-factor). Step-up applies.
- `POST /api/v1/users/{id}/setup-link` (answers `{"path":"/auth/setup","code":"…","purpose":"setup"|"reset","expires_at":"…"}`; the link is `<public_url><path>#<code>`), `DELETE /api/v1/users/{id}/totp`, `POST /api/v1/users/{id}/unlock`: admins only, step-up applies.
- `GET /api/v1/auth/config` and `POST /api/v1/auth/password`, `/auth/totp`, `/auth/setup`, `/auth/link`, `/auth/logout`, `/auth/reauth`, `/auth/passkey/begin`, `/auth/passkey/finish`, `/auth/reauth/passkey/begin`, `/auth/reauth/passkey/finish`: the sign-in flow. uptight-web calls them with its relay token; scripts normally don't.
- Step-up: with built-in sign-in, every change under `/api/v1/users` and `/api/v1/tokens`, `POST /api/v1/me/tokens`, `POST /api/v1/me/totp`, `DELETE /api/v1/me/totp`, `POST /api/v1/me/totp/recovery-codes`, `POST /api/v1/me/passkeys/begin` and `DELETE /api/v1/me/passkeys/{id}` answer 403 `reauthenticate` when the session's last sign-in is older than `auth.session.reauth_window`. Tokens are not sessions, so they are never asked.
- Refused changes answer `{"error":"<sentence>","reason":"<code>"}`: 409 `own_account` (your own role or account), 409 `last_admin`, 409 `config_managed`, 409 `user_exists` or `token_name_taken`, 403 `role_above_own`, 403 `personal_token_of_another_user`, 403 `token_cannot_create_tokens`, 403 `header_user_tokens_off`, 400 `no_user` (the credential has no user, such as the api_token alone).

## MCP server

Central serves a read-only [MCP](https://modelcontextprotocol.io) server at `/mcp` on its own listener (default `:8090`), for AI assistants (Claude Code, Claude Desktop, any MCP client), so they can answer "what is down and why" from Uptight's own data. It uses the streamable HTTP transport, stateless, with JSON responses, so it works behind a plain reverse proxy. Each tool runs one `GET /api/v1` route in-process, so its answers equal the API's.

### Connect Claude Code

```sh
claude mcp add --transport http uptight https://<hub>/mcp --header "Authorization: Bearer <token>"
```

- `<hub>` is central's own internal hostname, the one agents push to (or the HA load balancer), where your proxy routes `/mcp` to the hub port. It is not uptight-web's hostname: that one sits behind the SSO console, which an MCP client cannot pass. Settings → Config shows this command when MCP is on.
- Add `--scope user` to use it from every directory. Never use `--scope project` with a literal token: `.mcp.json` is committed. If you need it, write `"Authorization": "Bearer ${UPTIGHT_MCP_TOKEN}"` in `.mcp.json` and export the variable.
- For a local `make up`, use `http://localhost:8090/mcp` with token `dev-mcp-token-0123`.
- If `/mcp` answers 502 or 503 through a follower, the cluster has no reachable leader: check `GET /api/v1/cluster` on each node directly (answered locally).

### Tokens

- **Personal and service account MCP tokens** (0.11). Create one on Account → Tokens or Settings → Tokens with the kind MCP, or with `sudo uptight tokens create --service claude --kind mcp --role viewer`. It starts with `upt_mcp_`, expires, and each call runs with its role: a viewer token reads everything a viewer sees, but not the audit log. `/mcp` serves these tokens while `mcp.enabled: true` (new package installs set it) or while `mcp.tokens` has a token. See [Users and roles](#service-accounts-and-tokens).
- `mcp.enabled: false` turns `/mcp` off, even with tokens. `GET /api/v1/cluster` lists the capability `mcp` while `/mcp` is on.
- A new package install writes one token named `default` into `/etc/uptight/server.yaml` (`sudo grep -A4 '^mcp:' /etc/uptight/server.yaml`).
- An upgraded install keeps its server.yaml untouched, so MCP stays off (`/mcp` is 404) until you add a token or `mcp.enabled: true`.
- The tokens in `mcp.tokens` read everything a viewer reads, plus the audit log, as before.
- To add one, generate it with `od -An -N16 -tx1 /dev/urandom | tr -d ' \n'`, add it under `mcp:` and run `sudo systemctl restart uptight` on every node:
  ```yaml
  mcp:
    tokens:
      - name: alice
        token: <hex>
  ```
- Or set `UPTIGHT_MCP_TOKEN` in `/etc/uptight/env` (a token named `env`).
- The rules: each token is at least 16 characters, printable ASCII without spaces, unique, and different from `api_token` and every enrollment token; names are 1-64 letters, digits, `.`, `_` or `-`, and unique.
- **Rotate:**
  1. add the new token next to the old one and restart;
  2. switch the client (`claude mcp remove uptight`, then `claude mcp add …` with the new token);
  3. delete the old entry and restart again.

  In a cluster, restart the followers first and the leader last, one node at a time: the leader alone checks MCP tokens, so clients keep working and only one failover happens.
- Give each person or bot its own named token, so the log says who called what.

### Proxy

Route `/mcp` to the hub port on central's own internal hostname (or the HA load balancer), not to uptight-web. Do not route `/mcp` through the SSO console in front of uptight-web: MCP clients cannot do SSO, and the bearer token is the auth. Turn buffering off and allow a long read timeout. nginx, as its own server block:

```nginx
server {
    listen 443 ssl;
    server_name uptight-central.internal;
    # ssl_certificate and ssl_certificate_key as for your other internal hosts
    location = /mcp {
        proxy_pass http://127.0.0.1:8090;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        # keep /mcp internal:
        allow 10.0.0.0/8;
        deny all;
    }
}
```

HAProxy, on the frontend of central's internal hostname:

```
frontend uptight-central-in
    acl uptight_mcp path /mcp
    # keep /mcp internal
    http-request deny if uptight_mcp !{ src 10.0.0.0/8 }
    use_backend uptight_mcp if uptight_mcp
backend uptight_mcp
    # no "option http-buffer-request" here
    timeout server 300s
    option forwardfor
    server central 127.0.0.1:8090
```

In a cluster, point the backend at any node (or the load balancer): followers forward `/mcp` to the leader.

### Tools

| Tool | Returns | Main parameters |
|---|---|---|
| `summary` | Fleet-wide health counts, open incidents, failed deliveries, config OK and the problems per check type (`by_type`); call it first | none |
| `dashboard` | Checks grouped by server, service, check type or flat, with 24h history strings, hosts affected per group and the issues per check type (`type_counts`, and `by_type` for only the types with problems) | `view`, `sort`, `status`, `type`, `tag`, `q`, `expand`, `collapse`, `page`, `per_page` |
| `list_checks` | Checks with status, message, owner, host, tags; a note gives the total and next offset | `status`, `type`, `env`, `owner`, `source`, `agent`, `q`, `limit`, `offset` |
| `get_check` | One check: state, definition, ownership, settings (`retry_interval_ms`, `max_ms`, `zip`), routing, mutes, 24h stats | `name` |
| `check_results` | A check's results, newest first, with failure details | `name`, `limit`, `before`, `problems`, `from` and `to` (a time window) |
| `check_history` | A check's uptime and latency buckets, and a disk's peak used and inode % (`max_value`, `max_value2`); a summary with p95, the latency flag and the range's incidents | `name`, `range` (24h, 7d, 30d, 90d) |
| `list_incidents` | Incidents, newest first unless sorted, with each open disk, cpu, memory or io incident's live % (`value`) | `state`, `check`, `env`, `severity`, `type`, `host` (prefix), `sort` (newest, oldest, level, duration, value), `limit`, `before_id`, `offset` |
| `get_incident` | One incident with its timeline and deliveries | `id` |
| `list_agents` | Enrolled agents: host, version, last push, silent or revoked, upgrade state (ring, target, state, reason), vulnerability counts (actionable, total) | `limit`, `offset` |
| `list_servers` | The server inventory: one row per server with its worst status, check counts, facts, tags, agent and (when reported) vulnerability counts; counts of servers by status | `sort` (problems, name, last_seen), `status`, `q`, `page`, `per_page` |
| `get_server` | One server: its row, every live check with 24h history, its open incidents, and `containers` when its agent reports Docker | `id` |
| `list_disks` | The disk inventory: one row per disk check (agents and data sources) with host, server id, mount, status, used and inode %, size, used and free bytes, thresholds and `threshold_source` (default, discovery_rule, agent_check or data_source, with its name and file), and the fill-time `forecast`; counts of disks by status | `sort` (used, fill, free, host, mount), `status`, `q`, `page`, `per_page` |
| `list_containers` | The container inventory (`GET /api/v1/inventory/containers`): one row per compose service or standalone container with its state, image, verdict and why, its check's status and its latest health, replicas and restarts; `needs_agent` lists servers whose agent is too old for a container check the config gives it | `sort` (status, host, name, image, restarts), `status`, `state`, `health`, `verdict`, `server`, `host`, `project`, `image`, `q`, `page`, `per_page` (default 50, at most 200) |
| `find_package` | The package inventory (`GET /api/v1/packages`): which servers have a package and at which versions, or packages matching part of a name; `q`, `name`, `host`, `version`, `page` and `per_page` (default 50, at most 200) | none |
| `get_agent_upgrades` | The agent upgrade rollout: central's version, each ring's target, window, gate, canary, halt and counts | none |
| `list_discovered` | Discovered items waiting for approval or ignored | `status`, `hosts_limit` |
| `list_decisions` | Watch and ignore decisions with scope, who and when | none |
| `list_mutes` | Mutes, active and recently ended | `active` |
| `list_services` | Services with rolled-up status and members | none |
| `config_status` | Config source, live revision, last reload, notices, cluster, dead-man, MCP token names | none |
| `list_config` | Every config object of one kind, secrets redacted | `kind` |
| `export_config` | One UI-owned object as YAML for git (git-owned objects answer 409) | `kind`, `name` |
| `audit_log` | Who did what to which target, newest first | `target_kind`, `target`, `limit`, `before_id` |
| `cluster_status` | The leader's HA view: role, lease, nodes, dead-man | none |
| `list_maintenance` | Maintenance windows with active, current end and next start, including deploy windows (read-only) | none |
| `list_status_pages` | Status pages with title, services and public path | none |
| `list_vulnerabilities` | CVEs in the servers' OS packages, one per CVE: severity, KEV, EPSS, fix states, servers, actionable; the summary counts and feed states | `kev`, `severity`, `fix`, `env`, `agent`, `accepted`, `actionable`, `q`, `rows`, `limit`, `offset` |
| `get_vulnerability` | One CVE: description, sources, every server row, accepts and alert checks | `cve` |
| `who_is_on_call` | Every on-call rotation: who is on call now (the channel, after overrides) and until when, the next 4 weeks of shifts, overrides | none |
| `incident_escalation` | One incident's escalation chains: state, steps sent, next step due, why it stopped | `id` |

- `list_checks`, `check_results`, `list_incidents`, `audit_log` and `list_agents` default to 50 items and clamp `limit` to 1..500 (a value outside that range is replaced, with a note); `dashboard` `per_page` defaults to 10 and is clamped to 200, `list_servers` and `list_disks` `per_page` defaults to 50 and is clamped to 200, and `list_discovered` `hosts_limit` defaults to 20 and is clamped to 500; the other lists return everything the API returns, cut at 100 KB with a note.
- A result over 100 KB is cut, and a note saying how to narrow it comes before the cut text.
- Claude Code limits tool output to 25,000 tokens by default; set `MAX_MCP_OUTPUT_TOKENS=40000` to see full 100 KB results.
- At most 8 tool calls run at once per node; more get a "busy, retry" tool error.
- An API error comes back as a tool error with the API's message.

### Security

- Read-only by construction: a fixed allowlist of GET routes, checked against the API's router and the role's permissions on every call; nothing can ack, mute, edit, reload or test.
- Its own tokens: `api_token`, API tokens (`upt_api_…`) and the relay token do not open `/mcp`, and an MCP token does not open `/api/`. The MCP server needs no `api_token` on the client.
- Secrets stay as in the API: channel literals are `[redacted]` and specs show `${secret:name}` names only. But results, messages and the audit log are visible to whoever holds a token, and through them to the AI provider.
- Keep `/mcp` internal (VPN or private network); do not expose it on a public status hostname.
- Results contain text from monitored endpoints and agents (check messages, HTTP details, hostnames, tags) and from UI users (mute reasons, notes). An endpoint you monitor can try to steer the assistant (prompt injection). Do not auto-approve write-capable tools in the same session.
- Each call is logged (`mcp tool call`, with `token_name`, the tool, the status, the HTTP status and the duration), never with the token or the arguments. A rejected token is logged as WARN `mcp unauthorized` with the remote address, at most once a minute per address.

## server.yaml reference

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:8090` | HTTP listen address |
| `database_url` | required | PostgreSQL URL (override: `UPTIGHT_DATABASE_URL`) |
| `api_token` | required | Bearer token for `/api/`, with admin rights; HA nodes also use it to trust each other (override: `UPTIGHT_API_TOKEN`) |
| `public_url` | | uptight-web's browser-facing URL (scheme, host, optional port; no path, user, query or fragment): the base of alert links and of setup, reset and break-glass links, and the origin uptight-web checks form posts against. uptight-web reads it from central. Required in native mode, and https unless the host is loopback (`localhost`, `*.localhost`, 127.x.x.x as a full dotted quad, `[::1]`) or `auth.allow_http` is set. Checked in every mode: no trailing dot, `%`, IPv4-mapped IPv6 address or non-ASCII host (use punycode), and a port without leading zeros. An https URL on a host other machines reach makes uptight-web serve https itself ([Built-in https](#built-in-https)) |
| `secrets_file` | | YAML map of secrets |
| `config.dir` | | Local config directory (exactly one of `dir` or `git`) |
| `config.git.url` / `branch` / `workdir` | `main`, `/var/lib/uptight/config` | Git repository holding config |
| `config.poll` | `60s` | Config poll interval |
| `retention.raw` | `720h` | Raw result retention (daily partitions dropped); at least `24h` |
| `retention.hourly` | `9600h` | Hourly roll-up retention (monthly partitions dropped); at least `retention.raw` |
| `concurrency` | `256` | Maximum concurrent checks |
| `ping_privileged` | `false` | Use raw ICMP sockets |
| `agents.enrollment_tokens` | none | List of `{name, token, tags}`. Agents enroll with one of these tokens; each `token` must be at least 16 characters and unique, and its `tags` rank above only the agent's host facts (see [Agent facts](#agent-facts)). With no tokens, agents cannot enroll |
| `UPTIGHT_ENROLLMENT_TOKEN` (env) | | Adds one more enrollment token, named `env`, with no tags |
| `agents.push_interval` | `15s` | Push interval sent to agents |
| `agents.silent_after` | `45s` | An agent is silent (heartbeat down, its checks `unknown`) after this long without a push; at least 2 x `push_interval` |
| `agents.late_result_age` | `5m` | Results older than this (after clock-skew correction) go to history only and never alert |
| `mcp.tokens` | none (off) | List of `{name, token}` for the [MCP server](#mcp-server) at `/mcp`; each token at least 16 printable non-space characters, unique, different from `api_token` and every enrollment token. With none, and without `mcp.enabled: true`, `/mcp` answers 404 |
| `mcp.enabled` | (on when `mcp.tokens` has a token) | `true` serves `/mcp` for MCP tokens made in Settings → Tokens or with `uptight tokens create`, even with no `mcp.tokens`; `false` turns `/mcp` off |
| `UPTIGHT_MCP_TOKEN` (env) | | Adds one more MCP token, named `env` |
| `maintenance.tokens` | none | List of `{name, token}` for deploy jobs ([Deploy windows](#deploy-windows-jenkins)); each token at least 32 printable non-space characters, unique, different from `api_token`, every enrollment token and every MCP token. A token may only open, change, end and list maintenance windows |
| `UPTIGHT_MAINTENANCE_TOKEN` (env) | | Adds one more maintenance token, named `env` |
| `auth.mode` | `native` (from 0.13; `header` before) | `native`: [built-in sign-in](#built-in-sign-in), which needs `public_url`, `auth.secret_key` and a relay token; without them central exits 78 and lists what is missing. `header`: uptight-web passes on the user your sign-in proxy names ([Use a sign-in proxy instead](#use-a-sign-in-proxy-instead)); uptight-web still needs a relay token. uptight-web follows this setting. central reads the `auth` block only at start, every HA node needs the same block, and an older central refuses a server.yaml that has one |
| `auth.allow_http` | `false` | `true` lets native mode use a plain-http `public_url` on a host that is not loopback, such as `http://192.168.1.10:8091`. Passwords and session cookies then cross the network unencrypted, and admins see a banner. No effect in header mode. Replaces `UPTIGHT_WEB_ALLOW_HTTP` |
| `auth.web_tokens` | none | List of `{name, token}`: [relay tokens](#uptight-webs-relay-token) uptight-web sends as `UPTIGHT_WEB_TOKEN`. Each token at least 32 printable non-space characters, unique, different from `api_token` and every enrollment, MCP and maintenance token |
| `UPTIGHT_WEB_TOKEN` (env) | | Adds one more relay token, named `env` |
| `auth.secret_key` | | Base64 of 32 random bytes (`head -c 32 /dev/urandom \| base64`, or `uptight auth init`). Encrypts two-factor secrets; required in native mode. Back it up apart from the database: losing it means `uptight users totp-reset` for everyone with two-factor (override: `UPTIGHT_AUTH_SECRET_KEY`) |
| `auth.previous_secret_keys` | none | Old keys, only to decrypt during a key change: put the new key in `secret_key` and the old one here, restart every node, run `uptight auth reseal`, then remove the old key |
| `auth.header.default_role` | `admin` | The role of a new header user: `none` (waits for an admin), `viewer`, `responder`, `editor` or `admin`. `admin` keeps an upgraded install as it was |
| `auth.header.tokens` | `false` | `true` lets header users own API and MCP tokens. Off by default because a token keeps working after the proxy drops the person. Service accounts own tokens either way |
| `auth.header.role_mapping` | none | Roles from your proxy's groups (Team): accepted, but not used yet; it comes in a later release |
| `auth.header.identity_header` | `X-Forwarded-User` | The request header your sign-in proxy names the user in; uptight-web reads it. Not `Authorization`, `Cookie`, `Host`, `X-Uptight-*` or `X-Forwarded-For`/`Proto`/`Host`. Replaces `UPTIGHT_WEB_IDENTITY_HEADER` |
| `auth.header.groups_header` | | Your proxy's groups header, for example `X-Forwarded-Groups`, passed to central with the relay token; not the identity header. Replaces `UPTIGHT_WEB_GROUPS_HEADER` |
| `auth.header.default_user` | `web` | The user of a request without the identity header (1-256 bytes, no control characters). Replaces `UPTIGHT_WEB_DEFAULT_USER` |
| `auth.header.proxy_addrs` | none | Your sign-in proxy's addresses and CIDRs: uptight-web takes the identity header only from them. Required when native mode also has `auth.header.enabled: true`. Replaces `UPTIGHT_WEB_PROXY_ADDRS` |
| `auth.tokens.default_lifetime` / `max_lifetime` | `2160h` / `8760h` | How long a new API or MCP token lives by default, and at most. Tokens always expire, after at most 365 days |
| `auth.api_token_access` | `admin` in header mode, `off` in native mode | What the api_token opens under `/api/` in native mode: `off` (it only links HA nodes) or `admin` |
| `auth.local.enabled` | `true` | Local accounts may sign in. Native mode needs it on until OIDC arrives. When it is off, password and passkey sign-in, setup and reset links and password changes are refused (400 `local_disabled`); only a break-glass link works |
| `auth.local.require_totp` | `admin` | Who must have two-factor: `admin`, `all` or `none`. Anything but `none` needs `auth.secret_key` |
| `auth.local.password_min_length` | `12` | Shortest password, at least 8 |
| `auth.local.bootstrap.enabled` | `true` | While no admin can sign in, the leader logs a one-time setup link for the first admin at start ([The first admin and new accounts](#the-first-admin-and-new-accounts)). `false` turns it off |
| `auth.local.bootstrap.username` | `admin` | The user that link is for, created as an admin if needed (the same rules as `uptight users create`) |
| `auth.local.passkeys` | `true` | Local accounts may add [passkeys](#passkeys) and sign in with them. They work only when `public_url` has a host name (not an IP address) over https, or is `localhost` over http, in native mode (plain http on a LAN address, which `auth.allow_http` allows for passwords, is not enough); otherwise central logs a WARN at start and the web UI hides them |
| `auth.local.lockout.attempts` / `window` / `duration` | `10` / `15m` / `15m` | This many failures within `window` lock an account's password sign-in for `duration` |
| `auth.session.idle_timeout` / `absolute_timeout` | `8h` / `24h` | A session ends after this long without activity, or this long after sign-in. `absolute_timeout` at most `720h` |
| `auth.session.device_idle_timeout` / `device_absolute_timeout` | `336h` / `720h` | The same for "Keep me signed in on this device" (offered after two-factor or a passkey only). `0` removes the option |
| `auth.session.reauth_window` | `15m` | Managing users or tokens, creating a token, changing your two-factor, new recovery codes, and adding or removing a passkey need a sign-in within this window |
| `auth.oidc`, `auth.header.enabled` | | For OIDC sign-in, which comes in the next release. Central checks them, but does not use them yet |
| `ha.node_id` | the hostname | This node's name in the cluster: 1-64 letters, digits, `.`, `_` or `-` (override: `UPTIGHT_NODE_ID`) |
| `ha.advertise_url` | `http://<hostname>:<listen port>` | The URL other nodes use to forward to this node when it leads (override: `UPTIGHT_ADVERTISE_URL`) |
| `ha.lease_ttl` | `10s` | Leader lease length; at most `30s` |
| `ha.renew_every` | `2s` | Lease renew interval; `renew_every` x 3 must be at most `lease_ttl` |
| `deadman.url` | (off) | Dead-man's switch URL, a secret (override: `UPTIGHT_DEADMAN_URL`) |
| `deadman.method` | `GET` | `GET`, `HEAD` or `POST` |
| `deadman.interval` | `1m` | Heartbeat interval; at least `10s` |
| `deadman.timeout` | `10s` | Heartbeat timeout; less than `interval` |
| `vulnerabilities.enabled` | `true` | [Vulnerability detection](#vulnerabilities); `false` fetches and matches nothing (agents still report packages) |
| `vulnerabilities.refresh` | `24h` | How often each feed is refreshed; at least `1h` (`1h` recommended) |
| `vulnerabilities.nvd_api_key` | | Optional, a secret (`${secret:name}`; override: `UPTIGHT_NVD_API_KEY`); sent only to the host of `vulnerabilities.feeds.nvd` (nvd.nist.gov by default), and dropped on a redirect to another host; unused by the default data feeds |
| `vulnerabilities.feeds.ubuntu` / `nvd` / `kev` / `epss` | the official URLs | Feed URLs (see [Vulnerabilities](#vulnerabilities)); `nvd` is a base URL ending in `/` |
| `vulnerabilities.nixos.aliases` / `ignore` | none | Extra `name: ["vendor:product"]` CPE aliases for nix packages, and nix package names that never match |

API: `GET /healthz` (no auth; 200 `ok`, or 503 `db unavailable` when the database does not answer within 2s), and with the Bearer `api_token` or an API token with the role each route needs ([Users and roles](#users-and-tokens-api), which also lists `/api/v1/me`, `/api/v1/users` and `/api/v1/tokens`):

- `GET /api/v1/checks` (filters `owner`, `source`, `type`, `env`, `status` as comma lists, `agent`, `q`; optional `limit` 1..1000 and `offset`, with the total in `X-Total-Count`), `POST /api/v1/config/reload`
- `GET /api/v1/checks/{name}` (state, definition, ownership, settings (including `retry_interval_ms` when active, `max_ms`, the effective response-time limit, and `zip` when zip download validation is enabled), routing, services, mutes, 24h stats, disk thresholds (`disk_spec`) and fill-time forecast (`disk_forecast`), and for a container or container-runtime check `container`, its latest detail: replicas, image, health output, restarts, kept in memory and absent after a restart or failover until the next result); `GET /api/v1/checks/{name}/results?limit=&before=&from=&to=&problems=1` (`from` inclusive, `to` exclusive, both RFC 3339); `GET /api/v1/checks/{name}/history?range=24h|7d|30d|90d` (hourly buckets for 24h and 7d, UTC days for 30d and 90d; 7d starts 167 hours before the current hour; disk checks add `max_value` and `max_value2`; and `from`, `to`, `latency`, `monitored_since`, `retired_at`, `raw_since`, `summary` (counts, `avg_ms`, `max_ms`, `p95_ms`, `incidents_opened`), `incidents` (at most 50 overlapping the range, each with `level` and `peak_level`) and `incidents_overlapping`); `GET /api/v1/checks/{name}/incidents?limit=&before_id=`; `POST /api/v1/checks/{name}/test` (Test now; for agent checks, Run now: 202 `{queued, host, agent_id, expected_within_ms, queued_at, run_now_since}`, or 409 with the reason)
- `GET /api/v1/dashboard?view=server|service|type|all&sort=problems|name|type|change|issues|critical|warning|hosts&type=&status=&tag=k:v&q=&page=&per_page=&expand=&collapse=` (`expand` and `collapse` repeat with group keys; a `collapse` key is collapsed even with problems and is marked `hidden`, unless it is also in `expand`); `GET /api/v1/summary`
  - `view=type` groups the checks by check type: one group per type, with key `type:<type>`, kind `type` and a title such as `Disk`, `CPU`, `Memory`, `IO`, `HTTP`, `PM2`, `Container` or `Container runtime` (any other type is titled by itself).
  - Every group has `hosts_affected`: the number of distinct servers (agent id, or host for a check without an agent) with a check in the group that is not up.
  - `sort=issues` puts the groups with the most problem checks first (down + warning + unknown, then down, then title); `critical` the most down checks; `warning` the most warning checks; `hosts` the most `hosts_affected` (meant for `view=type`). They work on every grouped view; the checks inside a group, and the checks of `view=all`, sort as `problems`. `problems` stays the default.
  - `type_counts` lists every check type across all checks, whatever the view, filters or page (vulnerability checks are left out, as everywhere on the dashboard): `[{"type":"disk","title":"Disk","counts":{"total":40,"up":36,"warning":1,"down":3,"unknown":0,"critical":3},"hosts_affected":3}, …]`, most issues first.
  - `type` and `status` take comma lists; `status=critical` is rejected (use `down`: disk, cpu, memory and io checks show down as critical).
  - `by_type` (on the dashboard and on `GET /api/v1/summary`) is the short form of `type_counts`: only the check types with at least one down or warning check, as `[{"type":"disk","title":"Disk","down":3,"warning":1}, …]`. `down` includes critical; unknown checks are not counted. It is sorted by most down, then most warning, then title, and like `type_counts` it covers every check, whatever the view, filters or page. With no problems it is `[]`.
- `GET /api/v1/incidents?state=open|recent|all&check=&env=&severity=&type=&host=&sort=newest|oldest|level|duration|value&limit=&before_id=&offset=`; `GET /api/v1/incidents/{id}` (with its timeline); `POST /api/v1/incidents/{id}/ack`
  - `type` is a comma list of check types (`type=disk,cpu`).
  - `host` matches the start of the incident's `host`, ignoring case (`host=web` finds `web1` and `WEB-02`). An incident's `host` is its agent's display host for an agent check. For any other check it is the `host` tag the check had when the incident opened: a [data source](#hosts-without-the-agent-data-sources) check's host, or a host tag you set on a config check. It is `""` when there is neither (an outside check without a host tag).
  - `sort`: `newest` (the default, by id), `oldest`, `level` (down and critical before warning, then newest), `duration` (longest first: an open incident counts until now) or `value`. `value` puts the open disk, cpu, memory and io incidents first, highest live value first: a disk's used %, memory's used %, or cpu's or io's busy %, from central's latest measurement of the check. Every other incident follows, newest first: resolved ones, other types, and checks central has not measured since it started.
  - Each incident has `value`: that live % for an open disk, cpu, memory or io incident, else `null` (also on `GET /api/v1/incidents/{id}` and on the incidents of `GET /api/v1/servers/{id}`).
  - The response is `{"items":[…],"next_cursor":…,"sort":"level","offset":50,"next_offset":100,"prev_offset":0}`. With `sort=newest`, page with `before_id=<next_cursor>` as before. Any sort, newest included, can page with `offset` (at most 1000000): `next_offset` and `prev_offset` are the offsets of the next and previous pages, or `null` when there is none, and the first page is offset 0. A page asked for with `before_id` has no offsets. Offset pages can repeat or skip an incident when incidents open, resolve or change level (or, for `value`, when the live values change) between requests.
  - 400 for a bad `state`, `sort`, `limit` or `offset`, a `host` longer than 253 characters, `before_id` with a sort other than `newest`, or `before_id` together with `offset`.
- `GET /api/v1/mutes` (`?active=1` for active ones only); `POST /api/v1/mutes` (`{"kind":"check|server|service|tag","target":"…","tags":{…},"duration":"2h"}` or `"ends_at"`, optional `"reason"`); `DELETE /api/v1/mutes/{id}` (ends it)
- `GET /api/v1/audit?target_kind=&target=&limit=&before_id=` (Team: 403 with `needs: audit_log` without it; entries are recorded in every edition)
- Config objects, `{kind}` one of `checks`, `channels`, `alert-rules`, `services`, `discovery-rules`, `tag-rules`, `maintenance`, `status-pages`: `GET /api/v1/config/{kind}`; `POST /api/v1/config/{kind}` (`{"spec":"<YAML>"}`); `POST /api/v1/config/{kind}/validate`; `GET`, `PUT` (`{"version":N,"spec":"…"}`) and `DELETE /api/v1/config/{kind}/{name}`; `GET /api/v1/config/{kind}/{name}/export`. A create or update answers with the object and the validation `warnings` about it; for an escalation, an on-call rotation or an alert rule with an escalation, `not_running` says why it will not run when the edition lacks Team
- `POST /api/v1/config/checks/test` (test now of a draft, `{"spec":"…"}`); `POST /api/v1/config/channels/{name}/test` (send test)
- `GET /api/v1/config/notices`, `POST /api/v1/config/notices/{id}/dismiss`; `GET /api/v1/config/status`; `GET /api/v1/config/revisions?limit=`
- `GET /api/v1/servers?sort=problems|name|last_seen&status=&q=&page=&per_page=` (the server inventory; `status` is a comma list of worst statuses, `up`, `warning`, `down`, `unknown`, and `q` matches display host, hostname, id and IP facts; `per_page` defaults to 50, at most 200): `{sort, page, per_page, total, matched, statuses, servers}`, where `statuses` counts every server by worst status (`total`, `up`, `warning`, `down`, `unknown`, `critical`) and each server has `id`, `source` (`agent` for an enrolled agent; `<type>:<source>` for a host a [data source](#hosts-without-the-agent-data-sources) reports, such as `push:telegraf`, whose id is `source-<host>`), `display_host`, `hostname`, `last_seen_at`, `silent`, `status` (the worst status of its checks; `unknown` with none), `status_label` (`critical` when down only through disk, cpu, memory or io checks), `facts` (the [host facts](#agent-facts)), `tags` (effective tags, facts included), `agent` (`id`, `version`, `revoked`, `enrolled_at`; `null` for a server without an agent), `counts` (its checks by status, vulnerability alert checks left out) and, in an edition that detects vulnerabilities, `vulnerabilities` (`actionable`, `total`; absent otherwise). Retired agents are not listed. `GET /api/v1/servers/{id}` is that row plus `checks` (every live check of the server, problems first, each with `history_24h`), `incidents` (the open incidents of those checks, newest first; `group` is not filled in, see `GET /api/v1/incidents/{id}`) and, when its agent reports Docker or is too old for a container check the config gives it, `containers` (0.10.0): `runtime`, `version`, `api_version`, `check` (`<host>:docker-daemon`), `state` (`running`, `stopped` when the engine does not answer, or `disabled` by `containers.enabled: false`), `needs_agent` (the agent release needed before its containers are watched, `""` otherwise), `items`, `watched` and `builtin_counts` (the containers seen but never inventoried, by reason, such as `container:kubernetes` or `container:auto-remove`, from the agent's last push; in memory, so empty after a restart until the next push); 404 `{"error":"server not found"}` for an unknown or retired id
- `GET /api/v1/inventory/disks?sort=used|fill|free|host|mount&status=&q=&page=&per_page=` (the disk inventory: one row per live disk check, an agent's discovered disks and `agent_checks` of kind `disk` and every disk a [data source](#hosts-without-the-agent-data-sources) reports; `sort` is `used` (highest used % first, the default), `fill` (filling disks soonest to reach critical first, then the rest by used %), `free` (fewest available bytes first), `host` (then mount) or `mount` (then host), with disks lacking the value last; `status` is a comma list of `up`, `warning`, `down`, `unknown` (`critical` is a label: 400, use `down`); `q` matches host and mount; `per_page` defaults to 50, at most 200; a bad parameter is 400 `{"error":"invalid sort"}` and the like): `{sort, page, per_page, total, matched, statuses, disks}`, where `statuses` counts every disk by status (`total`, `up`, `warning`, `down`, `unknown`, `critical`) and each disk has `check` (the check name), `host` (display host), `server_id` (the id of `GET /api/v1/servers/{id}`: the agent id, or `source-<host>`), `source` (`agent`, or `<type>:<source>` such as `push:telegraf`), `mount`, `fstype` and `device` (`""` until reported), `status`, `status_label` (`critical` for a down disk), `message`, `last_result_at`, `used_pct`, `inodes_used_pct`, `size_bytes`, `used_bytes` and `avail_bytes` (the latest measurement; `null` before the first one since central started, and the sizes `null` when the source sends none), `thresholds` (`warn_pct`, `crit_pct`, `inode_warn_pct`, `inode_crit_pct`, the effective values; `null` before the agent's first computed assignment or for a data source no longer configured), `threshold_source`, `threshold_name` and `threshold_file`, and `forecast` (see [Fill-time forecast](#disk-space)). `threshold_source` is the most specific config level that sets at least one of the four thresholds (lower levels fill the rest, see [Disk space](#disk-space)): `default` (the built-in 85/95/85/95, or `discovery.disk`, when `threshold_name` is `discovery.disk`), `discovery_rule` (the watch rule of a discovered disk, also for a disk watched by decision, which takes the first matching watch rule's thresholds; `threshold_name` is the rule), `agent_check` (the `agent_checks` entry's `disk:` block; `threshold_name` is the entry) or `data_source` (the source's `disk:` block; `threshold_name` is the source). `threshold_file` is that level's config file (`ui` for one made in the web UI; `""` for `default`). A watch decision never sets thresholds, so it is never a `threshold_source`
- `GET /api/v1/agents` (optional `limit` 1..1000 and `offset`, with the total in `X-Total-Count`); `POST /api/v1/agents/{id}/revoke`; `DELETE /api/v1/agents/{id}` (retire); `POST /api/v1/agents/{id}/reset-key`
- `GET /api/v1/discovered?status=waiting|ignored&hosts_limit=` (default `waiting`)
- `GET /api/v1/packages?q=<substring>&name=<exact>&host=<prefix or id>&version=<exact>&page=&per_page=` (the package inventory: `packages` with each name's server count, version count and newest 10 versions with server counts; `matched`; `coverage` (servers, reporting, unsupported reasons with counts, no_report, truncated, building: servers whose list central is still indexing after an upgrade, whose packages are missing from the results); and `exact`, the package named by `name` or equal to `q`, with its versions (newest first, at most 200) and one row per server, version and arch, at most 500 rows with `rows_total` and `truncated`). `GET /api/v1/servers/{id}/packages?q=&page=&per_page=` (one server's report: reported, format, os, release, codename, kernel, unsupported, truncated, count, reported_at, agent_version, and its packages; a data-source server answers with no report, an unknown or retired one with 404)
- `GET /api/v1/inventory/containers?server=&host=&q=&project=&image=&state=&health=&verdict=&status=&sort=status|host|name|image|restarts&page=&per_page=` (the [container](#containers) inventory, 0.10.0: one row per container item an agent reports, a compose service with its replicas or a standalone container, whatever its verdict, plus one per watched identity whose containers are all gone (state `removed`). `server` keeps one server (its agent id); `host` keeps display hosts starting with it; `project` keeps one compose project; `image` is a substring, or a pattern when it holds `*` or `?` (as in a discovery rule); `q` matches host, identity, image, project, service and check name; `state` (`running`, `stopped`, `removed`), `health` (`healthy`, `unhealthy`, `starting`, `none`, `unknown`), `verdict` (`watch`, `ignore`, `waiting`) and `status` (watched rows only) are comma lists; `sort` defaults to `status`, problems first, then rows no check watches; `per_page` defaults to 50, at most 200; text filters at most 256 bytes). It answers `{sort, page, per_page, total, matched, states, healths, containers, needs_agent}`. `states` and `healths` count the rows every other filter keeps. Each row has `server_id`, `host`, `identity`, `display`, `state`, `runtime`, `image`, `project`, `service`, `replicas`, `restart_policy`, `verdict`, `reason` (`decision`, `rule`, `default` or `kept`), `rule`, `note`, `watched`, `check`, `check_source` (`discovered`, or `agent_check` for a row an `agent_checks` entry watches, which a decision does not change), the check's `status`, `status_label`, `message` and `last_result_at`, and from its latest result `health`, `running`, `total`, `restarts`, `runs`, `oom_killed` and `image_version` (`unknown` and `null` without a result: central keeps it in memory, so after a restart or failover until the next result). `needs_agent` lists `{server_id, host, version, needs}` for servers whose agent the version gate stops from watching containers: an agent older than 0.10.0 that the config gives a container check (an `agent_checks` entry of kind `container`). A pre-0.10 agent with none is not listed, since it sends no container items.
- `GET /api/v1/java?vendor=&host=&q=&page=&per_page=` (the Java inventory, one row per discovered java process, that is per server and identity, sorted by host then identity; `vendor` keeps one vendor, case-insensitive, and `vendor=unknown` the rows whose vendor is unknown; `host` keeps hosts whose display host starts with it; `q` matches host, identity, vendor, version and check name, case-insensitive; each filter at most 256 bytes; `per_page` defaults to 100, at most 200): `{page, per_page, total, matched, vendors, rows}`, where `vendors` counts the rows the `host` and `q` filters keep (the `vendor` filter left out, so each count is what choosing it would show) as `[{"vendor":"Eclipse Temurin","count":12}, …]`, most first, `""` for unknown, and each row has `server_id` (the agent id, as in `/api/v1/servers`), `host`, `identity`, `display`, `state` (`running`, or `ignored-builtin` for a build-tool daemon), `description` (its pids), `vendor`, `version`, `vendor_source` (`release`, `path` or `""`; see [Java vendor](#java-vendor)), `verdict` (`watch`, `ignore` or `waiting`), `watched` (a live check watches it: its discovered check, or an agent check of kind java naming it) and `check` (that check's name, `""` when none). Servers whose agent has no computed assignment yet are left out.
- `GET /api/v1/discovery/decisions`, `POST /api/v1/discovery/decisions`, `DELETE /api/v1/discovery/decisions/{id}[?action=watch|ignore]`
- `GET /api/v1/services`
- `GET /api/v1/alerting` (the live channels and alert rules in order, with how many live checks each reaches when down and when warning, the distinct `env`, `type` and service values of the live checks, `daily_digest` with its schedule, next run and latest run when configured, and `coverage`: `unrouted`, `critical_not_paged` (critical checks that reach no pushover or ntfy channel, when one is configured), `single_failure` (fail threshold 1), `rule_no_match` and `unused_channel` (channels no rule, check `extra_channels`, `maintenance_announce` or enabled `daily_digest` names), each with a count and up to 20 names); `GET /api/v1/alerting/explain?check=&level=down|warning` (the rules a check matches, its channels, reminder and how long a failure takes to alert, accounting for `retry_interval_ms` when `level=down`; 404 for an unknown check); `POST /api/v1/alerting/preview` (`{"spec":"<one alert rule, YAML or JSON>"}`: `problems`, how many live checks the draft matches with a sample, and how many checks' channels or reminder it would change; nothing is saved)
- `GET /api/v1/vulnerabilities`, `GET /api/v1/vulnerabilities/{cve}`, `POST /api/v1/vulnerabilities/{cve}/accepts`, `DELETE /api/v1/vulnerabilities/{cve}/accepts/{id}`, `GET /api/v1/agents/{id}/vulnerabilities`, `GET /api/v1/vulnerability-feeds`, `POST /api/v1/vulnerability-feeds/refresh` (see [Vulnerabilities](#vulnerabilities))
- `GET /api/v1/edition` (the edition, plan, licensee, expiry, notice, features and `max_hosts`, with `hosts`, the host count against the limit, under a host limit; see [Editions and plans](#editions-and-plans))
- `GET /api/v1/cluster` (this node's role, the leader, the cluster's nodes and the dead-man status; answered by every node itself). `capabilities` (0.10.0) lists the optional features this node's central serves, such as `["containers"]`, never `null`; uptight-web shows the matching Inventory tabs only when they are listed, and during a rolling upgrade each node answers for its own build
- `GET /api/v1/maintenance` (every config window with whether it is active, its current end and its next start, then the deploy windows live or ended in the last 7 days, newest first, with `source`, `created_by`, `active` and the full `window`)
- `POST /api/v1/maintenance/windows` (`{"targets":[{"service":"shop"}],"duration":"30m","reason":"…","announce":["slack-deploys"]}`; `duration` 1m..24h is required, `announce` optional; 201 with the window); `GET /api/v1/maintenance/windows/{id}` (with `open_incidents`); `PATCH /api/v1/maintenance/windows/{id}` (`{"duration":"15m"}` from now, or `{"ends_at":"<RFC 3339>"}`; at most 24h after the start); `DELETE /api/v1/maintenance/windows/{id}` (ends it now; 200 with the window, also when it had already ended). `maintenance.tokens` may call only these and `GET /api/v1/maintenance`
- `GET /api/v1/status-pages`; `GET /api/v1/status-pages/{name}` (with its notes); `GET /api/v1/status-pages/{name}/public` (the public page data that uptight-web's status listener renders); `POST /api/v1/status-pages/{name}/notes` (`{"message":"…","level":"info|degraded|outage"}`); `DELETE /api/v1/status-pages/{name}/notes/{id}` (clears it)

Mutating requests record the user in the audit log: the owner of an API token; with the `api_token`, the user named in `X-Forwarded-User` (a [header user](#header-users), who needs the role the route needs), or `api` without it. Authentication and permission refusals are listed in [The API](#users-and-tokens-api). Other errors are `{"error":"<msg>"}`, with two exceptions: a config write with problems answers 422 `{"ok":false,"problems":[…],"warnings":[…]}`, and a `PUT` of an object changed since it was read answers 409 `{"error":"object changed since you opened it","current_version":N}`. Other 409s (a name managed in git or already used, a resolved incident, a test of an internal check, the heartbeat, or a Run now refused for a silent, revoked, retired or too-old agent) carry a plain `{"error":…}`; a queued Run now answers 202. In a cluster, a 503 `{"error":"not leader"}` or `{"error":"not ready"}` and a 502 `{"error":"leader unreachable"}` come from [forwarding](#high-availability); retry them.

The newer lists (incidents, results, audit, mutes, config objects, notices, revisions) return the envelope `{"items":[…],"next_cursor":"…"|null}`. `limit` defaults to 50 (at most 500), and the next page is requested with `before_id=<next_cursor>` (incidents, audit) or `before=<next_cursor>` (results). `/incidents` also has `sort`, `offset`, `next_offset` and `prev_offset`, for the sorts other than newest (see above). Mutes, config objects and notices always return every item; revisions return the newest `limit`. The older lists (`/checks`, `/agents`, `/discovered`, `/services`, `/discovery/decisions`) stay plain arrays.

Agents use `POST /agent/v1/enroll` (enrollment token) and `POST /agent/v1/push` (agent key), not the admin token. `/mcp` (MCP server, its own tokens; see [MCP server](#mcp-server)) does not accept the admin token, API tokens or maintenance tokens.

## Ping privileges

Unprivileged ICMP needs the process group inside `net.ipv4.ping_group_range`. Docker's default allows this, so the compose setup uses `ping_privileged: false`. On hosts where the uptight group is excluded (for example RHEL/Rocky 8), set `ping_privileged: true`; the systemd unit grants `CAP_NET_RAW` for that.

## Releasing

Releases are built by GitHub Actions from a tag, and signed only by the maintainer, offline, after rebuilding everything locally and comparing it with CI's output. CI never holds a signing key: a compromised workflow can delay a release, but cannot get anything signed. The one-time setup (keys, buckets, GitHub settings) is in [deploy/GO-LIVE.md](deploy/GO-LIVE.md).

**What a release publishes.**

| Where | What |
|---|---|
| `https://apt.uptight.io` (`stable`, components `main` and `pro`) | `uptight`, `uptight-agent`, `uptight-web`, `uptight-archive-keyring` (main); Pro `uptight` and `uptight-web` (pro). amd64, arm64, armhf; `InRelease` signed with the archive key |
| `https://downloads.uptight.io/uptight-agent/<v>/` | the 10 agent builds and their `.sig` (the self-update URL); `LATEST`, for information only |
| `https://downloads.uptight.io/uptight/<v>/` | central and web tarballs, the agent's service files, `install.ps1`, `agent.example.yaml`, `THIRD_PARTY_NOTICES`, `SHA256SUMS` and `SHA256SUMS.asc` |
| `https://downloads.uptight.io/pro/<v>/` | the Pro tarballs, under the EULA |
| `ghcr.io/uptight-io/uptight`, `uptight-web` | `<v>`, `<minor>`, `latest` and the `-pro` variants; linux/amd64 and arm64; cosign keyless signatures; the per-platform digests in `SHA256SUMS`. Tags can be moved by any workflow of the repository, so pin by digest: the published compose.yaml does |
| GitHub release `<v>` | the Community files and signatures, published last |
| `https://uptight.io` | `install-agent.sh`, `install-agent.ps1`, `compose.yaml` (its images pinned to the signed digests), `uptight-archive-keyring.gpg` (`.asc`), `release-ed25519.pub` |

**Steps** (tags are bare `x.y.z`):

1. A pull request bumps `VERSION` in the Makefile, `web/package.json` and its lock. After it merges, tag uptight-pro `<v>` and push it, then tag uptight `<v>` and push it.
2. `release.yml` (environment `release`, approved by the maintainer) checks the versions and tests, then runs `scripts/release/build-binaries.sh` (agents with the release key list and `https://downloads.uptight.io/uptight-agent` built in, central and web tarballs, extras, notices), `scripts/release/build-debs.sh` in `ubuntu:18.04` (amd64 by `dpkg-buildpackage`, the other architectures and the Pro packages by `scripts/release/repack-deb.sh`), waits for uptight-pro's own `release.yml` to stage the Pro build, builds the images from the same binaries (`deploy/release/Dockerfile.*`, pushed by digest only), builds the unsigned apt index from the previous signed one, and leaves everything on a **draft** GitHub release.
3. The maintainer runs `scripts/release-sign.sh <v>` (`--first-release` the very first time) on the offline Mac, with the key volume detached: the rebuild runs npm build tooling, so the script asks for the volume only after every check passed. It rebuilds every binary, package, web tree and the Pro build from the tags with the same scripts and Go 1.27.1, compares them with the draft (binaries byte for byte; packages by a manifest of control fields and every file's path, mode, owner and SHA-256; images: each digest must be one single-platform image of its platform, its binary or tree must be the rebuild's, every file `apk add` wrote must be that of an Alpine package verified with the base image's keys, and nothing else may differ from the digest-pinned base image), checks that every apt index entry is a verified package or carried over from the previous signed index and that `Release` holds exactly the fields the index script writes, then signs its *own* files: the agents' `.sig` (`uptight-release sign`), `InRelease` and `Release.gpg`, and `SHA256SUMS.asc`. Nothing downloaded is ever executed. It uploads the signatures and starts `publish.yml`.
4. `publish.yml` (approved again) verifies every signature against the public keys at the tag, uploads exactly the files `SHA256SUMS` lists (downloads), then the apt pool, then the index with `InRelease` last, smoke-tests `apt install` on Ubuntu 18.04 to 26.04 and Debian 12 and 13, promotes the images to their tags (after checking each signed digest is a single-platform image, and each new index holds exactly the signed digests) and signs them with cosign, and publishes the GitHub release last, holding the signed files only. Central images therefore never move before the agents they order are downloadable.
5. The maintainer runs `deploy/cloudflare-pages/deploy.sh`: it downloads the release's `SHA256SUMS`, checks `SHA256SUMS.asc` with `gpgv` against `dist/keys/uptight-archive-keyring.gpg`, fills the agent SHA-256s into the installers (`deploy/install/fill-release-data.sh`), pins compose.yaml's images (both editions) to the indexes that hold exactly the signed digests, and deploys the site. A missing gpgv, a bad signature or an image tag naming anything else stops it.

**When a step fails.** `deploy/GO-LIVE.md` section 10 lists what stopped the first release: npm on the PATH and a `crane` login to ghcr.io before `release-sign.sh`, stopping gpg-agent before detaching the key volume, and R2 secrets that must hold the Access Key ID (32 characters) and Secret Access Key (64), not the token value. A failed `publish.yml` loses nothing: the signed files stay on the draft, so fix the cause and `gh run rerun <id> --failed`. Checking image signatures needs cosign 3.0 or later.

**Checking it all locally.** `scripts/check-installer.sh` (installers, fill-in and deploy.sh, with throwaway keys and a local test server), `scripts/check-compose.sh` (the compose file), and the dry run of `release.yml` (throwaway Ed25519 and GPG keys, a test bucket) exercise the pipeline without publishing anything.

## Public demo and website (Fly.io)

Two small Fly.io apps, each deployed with one script once `flyctl` is installed and logged in (`brew install flyctl`, `fly auth login`):

| App | Script | What |
|---|---|---|
| `uptight-demo` | `deploy/fly-demo/deploy.sh` | The read-only live demo: PostgreSQL, central, uptight-web with `UPTIGHT_WEB_DEMO=1`, an agent watching the machine and a feeder pushing six made-up hosts, on one always-on machine. It starts fresh on every restart. See `deploy/fly-demo/README.md`. |
| `uptight-site` | `deploy/fly-site/deploy.sh` | The website and docs (`site/`), served by Caddy; the machine sleeps while nobody visits. |
| (Cloudflare Pages) | `deploy/cloudflare-pages/deploy.sh` | The same website on Cloudflare Pages instead: free and static, no machine. Needs `npx wrangler login` once. Use one or the other. |

The website lives at `https://uptight.io` on Cloudflare Pages (`deploy/cloudflare-pages/deploy.sh`) and its "Try the live demo" buttons point at `https://demo.uptight.io`, a CNAME to the Fly demo (`fly certs add demo.uptight.io --app uptight-demo`). `deploy/GO-LIVE.md` is the step-by-step checklist.

**Demo mode.** `UPTIGHT_WEB_DEMO=1` makes uptight-web a public, read-only demo: a banner on every page, and every request that is not GET or HEAD refused before it reaches a route (a form goes back with a note, a script request gets 403), so nothing can be changed and no test or channel send reaches central. It needs central in header mode: the demo's server.yaml sets `auth.mode: header` with `auth.header.default_user: demo` and a relay token made at each boot (`deploy/fly-demo/entrypoint.sh`).

## Roadmap

### Done

| Plan | Delivered |
|---|---|
| 1 | Core server: config (git/dir), secrets, outside checks, evaluation, incidents, routing, channels, outbox, CLI, single-node server, packaging |
| 2 | Agent: enrollment, discovery, local checks, push protocol, buffering; central ingest, assignments and silent-agent incidents; services, tag rules and discovery rules |
| 3 | `uptight-web`: dashboard, checks, discovered, incidents, settings; UI-owned config objects, ack and mute |
| 4 | HA (Pro), dead-man's switch, maintenance and deploy windows, status pages, storm grouping, flapping |
| 5 | Data sources (push in Community; Prometheus, InfluxDB, SNMP, SSH, Netdata and Glances in Pro), issues by type, quiet after a config change, Servers inventory, On call now, How this check works, Security how to fix (Pro) |
| 6 | The agent on macOS, Windows and FreeBSD (and ARMv7 and x86 Linux); website agent and data source sections; the docs wiki |
| 7 | Problems by type everywhere, incident filters and sorts, Inventory → Disks and Java, the public demo, signed agent self-update, vulnerability remediation (Pro) |
| 8 | Inventory → Packages; Team, Business and Enterprise plans with host bands |
| 9 | Docker containers on Linux: Inventory → Containers, container checks (exited, unhealthy, crash-looping, out-of-memory-killed, removed) and `<host>:docker-daemon`, image discovery rules, `list_containers` |
| 10 | Users and roles behind your sign-in proxy: five roles, Settings → Users and Tokens, the Account page, service accounts, API and personal MCP tokens with a role and an expiry, uptight-web's relay token |
| 11 | Built-in sign-in: local accounts with Argon2id passwords and two-factor (TOTP, recovery codes), sessions with "keep me signed in", step-up, lockout, setup and reset links, break-glass; passkeys (WebAuthn) |

### Next

| Item | What |
|---|---|
| Kubernetes | A read-only reader per cluster: nodes and workloads (Deployments, StatefulSets, DaemonSets, CronJobs) in the inventory, with alerts for missing replicas, stuck rollouts, crash-looping pods, image pull failures, pods stuck Pending, nodes that aren't ready and failed jobs, one check per workload; a Helm chart |
| AWS (Team) | A read-only AWS data source per account and region, through an IAM role or access key: RDS and Aurora instances in the inventory (engine and version, instance class, storage, Multi-AZ, pending maintenance), with alerts on free storage, CPU, freeable memory, connections and replica lag read from CloudWatch, and on RDS events (failover, storage full, maintenance due). EC2 and load balancers next, then Azure and Google Cloud |
| Log checks | Alert on patterns in log files and journald, container logs later (for example more than 5 errors in 5 minutes), keeping only the matching lines, redacted, as incident evidence; not log storage or search |
| OIDC sign-in | Sign-in with OIDC (Okta, Entra ID, Google, Keycloak, Authentik), free in every edition; roles from your identity provider's groups (Team); SCIM provisioning, team-scoped roles, SAML (ask us), and audit export and access reviews (Business) |

### Later

| Item | What |
|---|---|
| Uptight Cloud | A hosted edition: one isolated Fly.io app and database per customer, provisioned from the website |
| More container setups | Podman; reading Docker through a TCP socket proxy; recipes for running the agent in a container with the host's socket mounted |
| Agent packages | A signed macOS installer package, a Windows MSI and a FreeBSD port; signed and notarized binaries |
| Platform services | Windows services and macOS launchd jobs as watched checks, like systemd units on Linux |
| OS update checks for macOS and Windows (Pro) | Flag hosts missing OS security updates: the macOS version against Apple's security releases, the Windows build and updates against Microsoft's security update API |
| Dependency vulnerabilities on every OS (Pro) | Match the npm, Python, Java, Go and Rust packages inside deployed apps against OSV, on Linux, macOS and Windows alike |
| SNMPv3 | Authenticated and encrypted SNMP for the snmp data source |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributors sign the [Contributor License Agreement](CLA.md) once, on their first pull request.

- **Ideas and feature requests**: post in [Ideas](https://github.com/uptight-io/uptight/discussions/categories/ideas) on GitHub Discussions, or open a [feature request](https://github.com/uptight-io/uptight/issues/new/choose). The [roadmap](#roadmap) shows what is coming.
- **Bugs**: open a [bug report](https://github.com/uptight-io/uptight/issues/new/choose) with your versions (`uptight version`, `uptight-agent version`).
- **Security problems**: report them privately, to security@uptight.io or as described in [SECURITY.md](SECURITY.md), never in a public issue.
- **Team and Business customers** may also email support@uptight.io. Sales: sales@uptight.io.

## License

Copyright (C) 2026 Brandon McCarthy

Uptight is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License, version 3 only, as published by the Free Software Foundation (SPDX: `AGPL-3.0-only`). It is distributed without any warranty. See [LICENSE](LICENSE).

The Pro build that runs the paid plans is published under the [Uptight Pro EULA](https://uptight.io/eula). The [Terms of Service](https://uptight.io/terms) and [Privacy Policy](https://uptight.io/privacy) are on the website.
