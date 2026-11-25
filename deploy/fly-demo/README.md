# Uptight public demo (Fly.io)

One Fly machine runs the whole demo: PostgreSQL, central, uptight-web in
read-only demo mode (`UPTIGHT_WEB_DEMO=1`), an agent watching the machine
itself, and a feeder that pushes six made-up hosts through a push data
source. Only uptight-web listens publicly (port 8080 behind Fly's proxy);
central, PostgreSQL and the tokens never leave the machine, and every
token is random per boot.

The database is inside the machine, so a restart or a deploy starts the
demo fresh. Visitors cannot change anything: every write is refused.

## Deploy

```sh
brew install flyctl
fly auth login
deploy/fly-demo/deploy.sh                 # app uptight-demo in iad
deploy/fly-demo/deploy.sh my-demo         # another app name (region: primary_region in fly.toml)
```

Cost: one `shared-cpu-1x` machine with 512 MB, always on: about $3-4 a
month (the demo uses about 100 MB; check fly.io/pricing for current rates).
The demo keeps 48 hours of raw results and 30 days of hourly summaries. To pay only while someone looks, set `auto_stop_machines = "stop"`
and `min_machines_running = 0` in `fly.toml` (the first visit then waits a
few seconds and starts with empty history).

## Try it locally

```sh
docker build -f deploy/fly-demo/Dockerfile -t uptight-demo .
docker run --rm -p 8080:8080 uptight-demo
```

Then open http://localhost:8080.
