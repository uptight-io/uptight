#!/bin/sh
# Deploys the Community edition of the Uptight demo to a Fly.io app of your
# own. Run from anywhere:
#   deploy/fly-demo/deploy.sh APP-NAME
# First time: install flyctl (brew install flyctl) and run `fly auth login`.
# The app name is required and must be free on Fly (or already yours). The
# region is primary_region in fly.toml (iad).
#
# The public demo (demo.uptight.io, the Fly app uptight-demo) is not this
# build: it runs the Pro build, deployed from the Pro repository's
# deploy/fly-demo-pro/deploy.sh. So this script refuses uptight-demo, and
# any app that holds a licence key (the Fly secret UPTIGHT_LICENSE), where
# the Community build would replace a Pro one. FORCE_PUBLIC_DEMO=1
# overrides both checks.
set -eu
APP="${1:-}"
if [ -z "$APP" ]; then
  echo "usage: deploy/fly-demo/deploy.sh APP-NAME" >&2
  echo "(the public demo, uptight-demo, is the Pro build: deploy it from the Pro repository's deploy/fly-demo-pro/deploy.sh)" >&2
  exit 2
fi
FORCE="${FORCE_PUBLIC_DEMO:-}"
if [ "$APP" = uptight-demo ] && [ "$FORCE" != 1 ]; then
  echo "refusing to deploy the Community build to uptight-demo: that app is the public demo, the Pro build," >&2
  echo "deployed from the Pro repository's deploy/fly-demo-pro/deploy.sh. Pick another app name, or set FORCE_PUBLIC_DEMO=1." >&2
  exit 1
fi
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CONF="$ROOT/deploy/fly-demo/fly.toml"
command -v fly >/dev/null || { echo "install flyctl first: brew install flyctl" >&2; exit 1; }
fly auth whoami >/dev/null 2>&1 || { echo "log in first: fly auth login" >&2; exit 1; }
if ! fly apps list --json | grep -q "\"$APP\""; then
  fly apps create "$APP"
elif [ "$FORCE" != 1 ] && fly secrets list --app "$APP" --json | grep -q '"UPTIGHT_LICENSE"'; then
  echo "refusing to deploy the Community build to $APP: it has a licence key (the Fly secret UPTIGHT_LICENSE)," >&2
  echo "so it runs the Pro build. Pick another app name, or set FORCE_PUBLIC_DEMO=1." >&2
  exit 1
fi
cd "$ROOT"
fly deploy --app "$APP" --config "$CONF" --dockerfile deploy/fly-demo/Dockerfile \
  --env "UPTIGHT_DEMO_URL=${UPTIGHT_DEMO_URL:-https://$APP.fly.dev}" --ha=false .
echo "Demo: https://$APP.fly.dev"
