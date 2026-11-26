#!/bin/sh
# Starts the demo: a fresh PostgreSQL, central, uptight-web (demo mode, the
# only listener reachable from outside, on :8080), an agent on this machine
# and the feeder. Every token is random and lives only in this machine; if
# any process stops, the machine exits and Fly restarts it, fresh.
set -eu

# A readable name for the agent's host (a Fly machine is a VM and may set
# it; under plain Docker this fails quietly and the container id stays).
hostname demo-server 2>/dev/null || true

hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
API_TOKEN=$(hex 24)
ENROLL_TOKEN=$(hex 16)
PUSH_TOKEN=$(hex 16)

# PostgreSQL, local only.
export PGDATA=/var/lib/postgresql/data
mkdir -p "$PGDATA" /run/postgresql
chown -R postgres:postgres /var/lib/postgresql /run/postgresql
su-exec postgres initdb -D "$PGDATA" -U postgres --auth=trust >/dev/null
su-exec postgres pg_ctl -D "$PGDATA" -o "-c listen_addresses=127.0.0.1" -w -l /var/lib/postgresql/log start >/dev/null
su-exec postgres createdb -U postgres -h 127.0.0.1 uptight

# A local stand-in for the on-call webhook: it accepts every delivery, so
# the demo shows alerts going out rather than a "deliveries failing" banner.
su-exec node node -e "require('http').createServer((q, r) => { q.resume(); q.on('end', () => { r.writeHead(204); r.end(); }); }).listen(9099, '127.0.0.1')" &
SINK=$!

# Central.
mkdir -p /etc/uptight /var/lib/uptight-agent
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
YAML
chown -R uptight /etc/uptight
chmod 0600 /etc/uptight/server.yaml /etc/uptight/secrets.yaml
su-exec uptight uptight server -c /etc/uptight/server.yaml &
PIDS="$SINK $!"
until curl -sf http://127.0.0.1:8090/healthz >/dev/null 2>&1; do sleep 1; done

# The web UI, read-only, the only public listener.
cd /opt/uptight-web
UPTIGHT_API_URL=http://127.0.0.1:8090 UPTIGHT_API_TOKEN=$API_TOKEN UPTIGHT_WEB_LISTEN=0.0.0.0:8080 \
  UPTIGHT_WEB_DEMO=1 UPTIGHT_WEB_DEFAULT_USER=demo NODE_ENV=production \
  su-exec node node server.js &
PIDS="$PIDS $!"

# An agent watching this machine (as root, so it sees every process).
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

# Stop the whole machine if any part stops (BusyBox sh has no wait -n).
while true; do
  for p in $PIDS; do
    if ! kill -0 "$p" 2>/dev/null; then
      echo "demo process $p exited; stopping" >&2
      exit 1
    fi
  done
  sleep 5
done
