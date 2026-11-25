#!/bin/sh
# Publishes the Uptight website and docs (site/) to Cloudflare Pages, a free
# static host. The live demo is an app and stays on Fly (deploy/fly-demo).
#   deploy/cloudflare-pages/deploy.sh [project-name]
# First time: npx wrangler login (opens your browser). The project is
# created on the first deploy. Then, in the Cloudflare dashboard, Workers &
# Pages → <project> → Custom domains: add uptight.io and www.uptight.io.
set -eu
PROJECT="${1:-uptight}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# Use a Node install under ~/.local when npx is not on the PATH.
if ! command -v npx >/dev/null; then
  for d in "$HOME"/.local/node-*/bin; do [ -x "$d/npx" ] && PATH="$d:$PATH"; done
fi
command -v npx >/dev/null || { echo "needs Node.js (npx)" >&2; exit 1; }
cd "$ROOT"
npx --yes wrangler@4 pages deploy site --project-name "$PROJECT" --branch main --commit-dirty=true
echo "Website: https://$PROJECT.pages.dev"
