#!/bin/sh
# Starts the demo: a fresh PostgreSQL, central, uptight-web (demo mode, the
# only listener reachable from outside, on :8080), an agent on this machine
# and the feeder. Every token is random and lives only in this machine; if
# any process stops, the machine exits and Fly restarts it, fresh.
set -eu

# Run a command as a service user (util-linux's setpriv; the variable is
# split into words on purpose).
AS_PG="setpriv --reuid=postgres --regid=postgres --init-groups"
AS_UPTIGHT="setpriv --reuid=uptight --regid=uptight --init-groups"
AS_WEB="setpriv --reuid=uptight-web --regid=uptight-web --init-groups"

# The Pro build's license key, from a Fly secret (fly secrets set
# UPTIGHT_LICENSE=...): written where central reads it, readable by central
# only, and taken out of the environment so no other process inherits it.
# Without it, or on the Community build, central runs as Community.
mkdir -p /etc/uptight
if [ -n "${UPTIGHT_LICENSE:-}" ]; then
  (umask 077; printf '%s\n' "$UPTIGHT_LICENSE" > /etc/uptight/license.key)
  chown uptight:uptight /etc/uptight/license.key
  chmod 0600 /etc/uptight/license.key
fi
unset UPTIGHT_LICENSE UPTIGHT_LICENSE_FILE

# A readable name for the agent's host (a Fly machine is a VM and may set
# it; under plain Docker this fails quietly and the container id stays).
hostname demo-server 2>/dev/null || true

hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
API_TOKEN=$(hex 24)
# uptight-web's relay token (48 hex characters; central wants at least 32).
WEB_TOKEN=$(hex 24)
ENROLL_TOKEN=$(hex 16)
PUSH_TOKEN=$(hex 16)

# Ubuntu's image ships an empty machine-id; give this boot one, so the
# agent has an id to use (a fresh machine each boot, like the database).
[ -s /etc/machine-id ] || hex 16 > /etc/machine-id

# PostgreSQL, local only.
export PGDATA=/var/lib/postgresql/data
mkdir -p "$PGDATA" /run/postgresql
chown -R postgres:postgres /var/lib/postgresql /run/postgresql
$AS_PG initdb -D "$PGDATA" -U postgres --auth=trust >/dev/null
$AS_PG pg_ctl -D "$PGDATA" -o "-c listen_addresses=127.0.0.1 -c jit=off" -w -l /var/lib/postgresql/log start >/dev/null
$AS_PG createdb -U postgres -h 127.0.0.1 uptight

# A local stand-in for the on-call webhook: it accepts every delivery, so
# the demo shows alerts going out rather than a "deliveries failing" banner.
$AS_WEB node -e "require('http').createServer((q, r) => { q.resume(); q.on('end', () => { r.writeHead(204); r.end(); }); }).listen(9099, '127.0.0.1')" &
SINK=$!

# Central.
mkdir -p /var/lib/uptight-agent
cp -R /opt/uptight-demo/config /etc/uptight/config
printf 'push_token: %s\n' "$PUSH_TOKEN" > /etc/uptight/secrets.yaml
cat > /etc/uptight/server.yaml <<YAML
listen: 127.0.0.1:8090
database_url: postgres://postgres@127.0.0.1:5432/uptight?sslmode=disable
api_token: $API_TOKEN
public_url: ${UPTIGHT_DEMO_URL:-http://localhost:8080}
config:
  dir: /etc/uptight/config
  poll: 1h
secrets_file: /etc/uptight/secrets.yaml
# A demo machine may run for months: keep its database small.
retention:
  raw: 48h
  hourly: 720h
agents:
  enrollment_tokens:
    - name: demo
      token: $ENROLL_TOKEN
# Vulnerability detection, the Pro build's (the Community build has none
# and ignores this block, silently): it matches the agent's Ubuntu packages
# and fetches only the feeds this fleet needs (no NVD without NixOS hosts).
vulnerabilities:
  enabled: true
# No sign-in: header mode with no proxy in front, so every visitor is the
# user "demo" (uptight-web's demo mode refuses every write). uptight-web
# reads this, and public_url for its Origin check, from central.
auth:
  mode: header
  header:
    default_user: demo
  web_tokens:
    - name: web
      token: $WEB_TOKEN
YAML
chown -R uptight:uptight /etc/uptight
chmod 0600 /etc/uptight/server.yaml /etc/uptight/secrets.yaml
$AS_UPTIGHT uptight server -c /etc/uptight/server.yaml &
PIDS="$SINK $!"
until curl -sf http://127.0.0.1:8090/healthz >/dev/null 2>&1; do sleep 1; done

# The web UI, read-only, the only public listener.
cd /opt/uptight-web
UPTIGHT_API_URL=http://127.0.0.1:8090 UPTIGHT_WEB_TOKEN=$WEB_TOKEN UPTIGHT_WEB_LISTEN=0.0.0.0:8080 \
  UPTIGHT_WEB_DEMO=1 NODE_ENV=production \
  $AS_WEB node server.js &
PIDS="$PIDS $!"

# An agent watching this machine (as root, so it sees every process). It
# also reports the machine's Ubuntu packages (dpkg), which central keeps
# per server and the Pro build matches against vulnerabilities.
# The agent runs as root, so its files must be root's: it gets its own
# (empty) secrets file rather than central's.
mkdir -p /etc/uptight-agent
: > /etc/uptight-agent/secrets.yaml
cat > /etc/uptight-agent/agent.yaml <<YAML
central_url: http://127.0.0.1:8090
allow_insecure_http: true
enrollment_token: "$ENROLL_TOKEN"
secrets_file: /etc/uptight-agent/secrets.yaml
aws_metadata: false
tags: { role: demo }
YAML
chmod 0700 /etc/uptight-agent
chmod 0600 /etc/uptight-agent/agent.yaml /etc/uptight-agent/secrets.yaml
uptight-agent run -c /etc/uptight-agent/agent.yaml &
PIDS="$PIDS $!"

# Made-up hosts through the push data source.
PUSH_TOKEN=$PUSH_TOKEN /opt/uptight-demo/feeder.sh &
PIDS="$PIDS $!"

# Stop the whole machine if any part stops (POSIX sh has no wait -n).
while true; do
  for p in $PIDS; do
    if ! kill -0 "$p" 2>/dev/null; then
      echo "demo process $p exited; stopping" >&2
      exit 1
    fi
  done
  sleep 5
done
