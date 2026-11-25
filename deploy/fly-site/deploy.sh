#!/bin/sh
# Deploys the Uptight website (site/) to Fly.io:
#   deploy/fly-site/deploy.sh [app-name]
# First time: brew install flyctl && fly auth login. A custom domain:
#   fly certs add uptight.example.com --app uptight-site   (then the DNS records it prints)
set -eu
APP="${1:-uptight-site}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
command -v fly >/dev/null || { echo "install flyctl first: brew install flyctl" >&2; exit 1; }
fly auth whoami >/dev/null 2>&1 || { echo "log in first: fly auth login" >&2; exit 1; }
fly apps list --json | grep -q "\"$APP\"" || fly apps create "$APP"
cd "$ROOT"
fly deploy --app "$APP" --config deploy/fly-site/fly.toml --dockerfile deploy/fly-site/Dockerfile --ha=false .
echo "Website: https://$APP.fly.dev"
