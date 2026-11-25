#!/bin/sh
# Deploys the Uptight public demo to Fly.io. Run from anywhere:
#   deploy/fly-demo/deploy.sh [app-name]
# First time: install flyctl (brew install flyctl) and run `fly auth login`.
# The app name must be free on Fly; the default is uptight-demo. The region
# is primary_region in fly.toml (iad).
set -eu
APP="${1:-uptight-demo}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CONF="$ROOT/deploy/fly-demo/fly.toml"
command -v fly >/dev/null || { echo "install flyctl first: brew install flyctl" >&2; exit 1; }
fly auth whoami >/dev/null 2>&1 || { echo "log in first: fly auth login" >&2; exit 1; }
if ! fly apps list --json | grep -q "\"$APP\""; then
  fly apps create "$APP"
fi
cd "$ROOT"
fly deploy --app "$APP" --config "$CONF" --dockerfile deploy/fly-demo/Dockerfile \
  --env "UPTIGHT_DEMO_URL=${UPTIGHT_DEMO_URL:-https://demo.uptight.io}" --ha=false .
echo "Demo: https://$APP.fly.dev"
echo "For demo.uptight.io: fly certs add demo.uptight.io --app $APP, then a DNS-only CNAME demo -> $APP.fly.dev in Cloudflare."
