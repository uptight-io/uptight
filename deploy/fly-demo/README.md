# Uptight public demo (Fly.io)

One Fly machine runs the whole demo: PostgreSQL, central, uptight-web in
read-only demo mode (`UPTIGHT_WEB_DEMO=1`), an agent watching the machine
itself, and a feeder that pushes six made-up hosts through a push data
source. Only uptight-web listens publicly (port 8080 behind Fly's proxy);
central, PostgreSQL and the tokens never leave the machine, and every
token is random per boot.

The image is Ubuntu 24.04 with PostgreSQL 16 from Ubuntu, so the agent
reports the machine's own packages (dpkg) like any Ubuntu server.

The database is inside the machine, so a restart or a deploy starts the
demo fresh. Visitors cannot change anything: every write is refused.

There is no sign-in: central's server.yaml (written by `entrypoint.sh`)
sets `auth.mode: header` with `auth.header.default_user: demo` and no
proxy in front, so every visitor is the user `demo`. uptight-web reads
that, and `public_url` (`UPTIGHT_DEMO_URL`, which `deploy.sh` sets to the
app's address) for its Origin check, from central, and reaches central
with a relay token made at each boot (`auth.web_tokens`), never the API
token.

This directory builds the Community edition. demo.uptight.io runs the Pro
build, deployed from the private Pro repository's `deploy/fly-demo-pro`
with this Dockerfile and runtime (`GO_TAGS=pro`, and the licence key in the
Fly secret `UPTIGHT_LICENSE`, which `entrypoint.sh` writes to
`/etc/uptight/license.key`); deploy this one only to another app name.

## Deploy

```sh
brew install flyctl
fly auth login
deploy/fly-demo/deploy.sh my-demo         # app my-demo (region: primary_region in fly.toml)
```

The app name is required: with none, `deploy.sh` prints its usage and
exits. It refuses `uptight-demo` and any app that already holds an
`UPTIGHT_LICENSE` secret, so the Community build never replaces the Pro
demo (`FORCE_PUBLIC_DEMO=1` overrides both checks; don't). demo.uptight.io
is deployed from the Pro repository's `deploy/fly-demo-pro`.

Cost: one `shared-cpu-1x` machine with 512 MB, always on: about $3-4 a
month (the demo uses about 170 MB, about 300 MB as the Pro build with
vulnerability detection; check fly.io/pricing for current rates).
The demo keeps 48 hours of raw results and 30 days of hourly summaries. To pay only while someone looks, set `auto_stop_machines = "stop"`
and `min_machines_running = 0` in `fly.toml` (the first visit then waits a
few seconds and starts with empty history).

## Try it locally

```sh
docker build -f deploy/fly-demo/Dockerfile -t uptight-demo .
docker run --rm -p 8080:8080 uptight-demo
```

Then open http://localhost:8080.
