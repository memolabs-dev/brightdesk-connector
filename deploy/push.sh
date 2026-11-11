#!/usr/bin/env bash
# Push the connector to the lab: https://brightdesk.memolabs.dev/mcp
# The code lives in /opt/demos/apps/brightdesk, run read-only by the lab-infra stack "brightdesk".
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"
npm test
npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null

ssh lab 'mkdir -p /opt/demos/apps/brightdesk'
rsync -a --delete --exclude='.*' --chmod=Du=rwx,Dgo=rx,Fu=rw,Fgo=r \
  --include='/src/***' --include='/node_modules/***' --include='/package.json' --include='/package-lock.json' --exclude='*' \
  "$here/" lab:/opt/demos/apps/brightdesk/
# The container only restarts if the stack already exists; data is in memory, so a restart resets the demo.
ssh lab 'docker ps -q --filter name=brightdesk | xargs -r docker restart >/dev/null'
echo "https://brightdesk.memolabs.dev/mcp"
