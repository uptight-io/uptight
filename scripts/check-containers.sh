#!/bin/bash
# The end-to-end test of the containers feature on a real Docker Engine
# (Linux; Colima's or Docker Desktop's VM will do). It builds central and
# the agent for the engine's platform from this tree and runs, on that
# engine:
#   - PostgreSQL and central (uptight-ci-pg, uptight-ci-central);
#   - the agent in a container (uptight-ci-agent, host uptight-ci-host) with
#     the engine's /var/run/docker.sock mounted read-only, enrolled with an
#     enrollment token;
#   - a compose project uptight-ci-web: service web, 2 replicas, restart:
#     unless-stopped (watched, up 2/2), and a compose run -d one-off of it
#     (builtin: never an item);
#   - uptight-ci-crash, restart: always, exiting 1 every 11s (a warning,
#     then down, by the crash-loop thresholds);
#   - uptight-ci-unhealthy, restart: unless-stopped, with a HEALTHCHECK that
#     fails (down, unhealthy);
#   - uptight-ci-rm, docker run --rm (builtin);
#   - uptight-ci-norestart, restart: no (waiting for approval, unwatched).
# It asserts through central's API (/api/v1/inventory/containers,
# /api/v1/discovered, /api/v1/checks, /api/v1/incidents). Then it takes the
# engine away from the agent (the agent container again, without the
# socket: the engine itself is shared and is never stopped) and asserts
# that <host>:docker-daemon goes down with an incident while the container
# checks get no result at all (no "no data" warning, no new incident), and
# that both recover once the socket is back.
#
# The engine must be rootful with its socket at /var/run/docker.sock on its
# own host (the agent's mount source; Colima's and Docker Desktop's are).
# Everything it creates is labelled uptight-ci=1 and removed by that label
# at the start and the end (KEEP=1 leaves it running); nothing else on the
# engine is touched. It takes about 5 minutes.
#
# usage: scripts/check-containers.sh [run|clean]
# Environment:
#   DOCKER_HOST     the engine (default: the docker CLI's)
#   COMPOSE         the compose command (default: docker compose, else
#                   docker-compose). Its engine must be DOCKER_HOST's, e.g.
#                   COMPOSE="colima ssh -- docker compose" on a Mac whose
#                   CLI has no compose plugin. The compose file is given on
#                   stdin, so it may run on another machine.
#   IMAGE           an image with sh and sleep (default debian:12)
#   PG_IMAGE        default postgres:17-alpine
#   PULL=1          pull missing images (otherwise a missing one fails)
#   KEEP=1          leave everything running at the end (then: clean)
set -euo pipefail

cd "$(dirname "$0")/.."

IMAGE=${IMAGE:-debian:12}
PG_IMAGE=${PG_IMAGE:-postgres:17-alpine}
LABEL=uptight-ci=1
NET=uptight-ci-net
STATE_VOL=uptight-ci-agent-state
PROJECT=uptight-ci-web
HOST=uptight-ci-host
API_TOKEN=uptight-ci-api-token-0123456789
ENROLL_TOKEN=uptight-ci-enroll-0123456789abcdef
VERSION=0.10.0

log() { echo "check-containers: $*" >&2; }
die() {
	log "FAIL: $*"
	if declare -F diagnose >/dev/null; then
		diagnose || true
	fi
	exit 1
}

compose_cmd() {
	if [ -n "${COMPOSE:-}" ]; then
		# shellcheck disable=SC2086
		$COMPOSE "$@"
	elif docker compose version >/dev/null 2>&1; then
		docker compose "$@"
	else
		docker-compose "$@"
	fi
}

# clean removes every container, network and volume labelled uptight-ci=1.
clean() {
	local ids
	ids=$(docker ps -aq --filter "label=$LABEL")
	if [ -n "$ids" ]; then
		# shellcheck disable=SC2086
		docker rm -f -v $ids >/dev/null
	fi
	ids=$(docker network ls -q --filter "label=$LABEL")
	if [ -n "$ids" ]; then
		# shellcheck disable=SC2086
		docker network rm $ids >/dev/null
	fi
	ids=$(docker volume ls -q --filter "label=$LABEL")
	if [ -n "$ids" ]; then
		# shellcheck disable=SC2086
		docker volume rm $ids >/dev/null
	fi
}

if [ "${1:-run}" = clean ]; then
	clean
	exit 0
fi
[ "${1:-run}" = run ] || {
	echo "usage: scripts/check-containers.sh [run|clean]" >&2
	exit 2
}

for c in docker curl python3 go; do
	command -v "$c" >/dev/null 2>&1 || {
		log "$c is needed"
		exit 2
	}
done
compose_cmd version >/dev/null 2>&1 || {
	log "no docker compose (set COMPOSE)"
	exit 2
}
os=$(docker version --format '{{.Server.Os}}')
[ "$os" = linux ] || {
	log "the engine runs $os, not linux"
	exit 2
}
case $(docker version --format '{{.Server.Arch}}') in
amd64 | x86_64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*)
	log "unsupported engine arch $(docker version --format '{{.Server.Arch}}')"
	exit 2
	;;
esac
for img in "$IMAGE" "$PG_IMAGE"; do
	if ! docker image inspect "$img" >/dev/null 2>&1; then
		[ "${PULL:-0}" = 1 ] || {
			log "image $img is not there; pull it or set PULL=1"
			exit 2
		}
		docker pull -q "$img" >/dev/null
	fi
done
log "$(docker version --format 'Docker {{.Server.Version}} (API {{.Server.APIVersion}}, min {{.Server.MinAPIVersion}})'), linux/$arch"

work=$(mktemp -d)
cleanup() {
	local st=$?
	if [ "${KEEP:-0}" = 1 ]; then
		log "KEEP=1: left running (central at $BASE, token $API_TOKEN); scripts/check-containers.sh clean removes it"
	else
		clean || true
	fi
	rm -rf "$work"
	exit $st
}
BASE=
trap cleanup EXIT
trap 'exit 130' INT TERM
clean

# --- build ------------------------------------------------------------------
log "building central and the agent for linux/$arch"
mkdir -p "$work/central/config" "$work/agent"
GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -ldflags "-X main.Version=$VERSION" \
	-o "$work/central/uptight" ./cmd/uptight
GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -ldflags "-X main.Version=$VERSION" \
	-o "$work/agent/uptight-agent" ./cmd/uptight-agent

cat >"$work/central/server.yaml" <<EOF
database_url: postgres://postgres:ci@pg:5432/uptight?sslmode=disable
config:
  dir: /opt/uptight/config
ping_privileged: false
vulnerabilities:
  enabled: false
agents:
  push_interval: 5s
  silent_after: 30s
# No uptight-web here: the API token reads the API (header mode; a
# server.yaml without auth.mode is built-in sign-in, which needs more).
auth:
  mode: header
EOF
cat >"$work/central/config/agents.yaml" <<'EOF'
defaults:
  by_type:
    container: { interval: 10s }
    container-runtime: { interval: 10s }
EOF
cat >"$work/agent/agent.yaml" <<'EOF'
central_url: http://central:8090
allow_insecure_http: true
aws_metadata: false
discovery_interval: 10s
long_running: 15s
containers:
  enabled: auto
EOF
# The agent qualifies the socket by its owner (root) and group (root or
# docker, by name): a container's /etc/group has no docker group of the
# engine host's gid, so add it, as an agent image for Docker hosts would.
cat >"$work/agent/entry.sh" <<'EOF'
#!/bin/sh
chown -R 0:0 /opt/agent # docker cp keeps the copier's uid; agent.yaml must be root's
gid=$(stat -c %g /var/run/docker.sock 2>/dev/null || echo 0)
if [ "$gid" != 0 ] && ! getent group docker >/dev/null; then
	groupadd -g "$gid" docker
fi
exec /opt/agent/uptight-agent run -c /opt/agent/agent.yaml
EOF
chmod +x "$work/agent/entry.sh"

# --- central ----------------------------------------------------------------
docker network create --label "$LABEL" "$NET" >/dev/null
docker volume create --label "$LABEL" "$STATE_VOL" >/dev/null
docker run -d --name uptight-ci-pg --label "$LABEL" --network "$NET" --network-alias pg \
	-e POSTGRES_PASSWORD=ci -e POSTGRES_DB=uptight "$PG_IMAGE" >/dev/null
for i in $(seq 60); do
	docker exec uptight-ci-pg pg_isready -q -h localhost -U postgres && break
	[ "$i" = 60 ] && die "PostgreSQL did not start"
	sleep 1
done

docker create --name uptight-ci-central --label "$LABEL" --network "$NET" --network-alias central \
	-p 127.0.0.1::8090 -e UPTIGHT_API_TOKEN=$API_TOKEN -e UPTIGHT_ENROLLMENT_TOKEN=$ENROLL_TOKEN \
	"$IMAGE" /opt/uptight/uptight server -c /opt/uptight/server.yaml >/dev/null
docker cp -q "$work/central" uptight-ci-central:/opt/uptight
docker start uptight-ci-central >/dev/null
BASE="http://$(docker port uptight-ci-central 8090/tcp | head -1)"
for i in $(seq 60); do
	curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break
	[ "$i" = 60 ] && die "central did not start at $BASE"
	sleep 1
done
log "central at $BASE"

api() { curl -fsS --max-time 10 -H "Authorization: Bearer $API_TOKEN" "$BASE$1"; }

# --- the workloads ----------------------------------------------------------
compose_file() {
	cat <<EOF
name: $PROJECT
services:
  web:
    image: $IMAGE
    command: ["sleep", "infinity"]
    init: true
    restart: unless-stopped
    deploy: { replicas: 2 }
    labels: { uptight-ci: "1" }
networks:
  default:
    labels: { uptight-ci: "1" }
EOF
}
log "starting the workloads"
compose_file | compose_cmd -p "$PROJECT" -f - up -d --quiet-pull >/dev/null 2>&1 ||
	die "compose up failed: $(compose_file | compose_cmd -p "$PROJECT" -f - up -d 2>&1 | tail -5)"
compose_file | compose_cmd -p "$PROJECT" -f - run -d --no-deps web sleep 3600 >/dev/null 2>&1 ||
	die "compose run failed"
docker run -d --name uptight-ci-crash --label "$LABEL" --restart always \
	"$IMAGE" sh -c 'sleep 11; exit 1' >/dev/null
docker run -d --name uptight-ci-unhealthy --label "$LABEL" --restart unless-stopped --init \
	--health-cmd 'exit 1' --health-interval 2s --health-retries 1 --health-start-period 0s \
	"$IMAGE" sleep infinity >/dev/null
docker run -d --rm --name uptight-ci-rm --label "$LABEL" --init "$IMAGE" sleep 3600 >/dev/null
docker run -d --name uptight-ci-norestart --label "$LABEL" --init "$IMAGE" sleep infinity >/dev/null

# --- the agent --------------------------------------------------------------
# start_agent [socket]: (re)creates the agent container, the same host and
# state volume (so the same enrolled agent), with or without the socket.
start_agent() {
	local mount=()
	if [ "${1:-}" = socket ]; then
		mount=(-v /var/run/docker.sock:/var/run/docker.sock:ro)
	fi
	docker rm -f uptight-ci-agent >/dev/null 2>&1 || true
	docker create --name uptight-ci-agent --label "$LABEL" --network "$NET" --hostname "$HOST" \
		-e UPTIGHT_ENROLLMENT_TOKEN=$ENROLL_TOKEN -v "$STATE_VOL:/var/lib/uptight-agent" ${mount[@]+"${mount[@]}"} \
		"$IMAGE" /opt/agent/entry.sh >/dev/null
	docker cp -q "$work/agent" uptight-ci-agent:/opt/agent
	docker start uptight-ci-agent >/dev/null
}
log "starting the agent"
start_agent socket

# --- assertions -------------------------------------------------------------
# q PATH PYTHON: fetches PATH from the API and runs PYTHON with d bound to
# the decoded JSON and the helpers below; q fails when PYTHON calls
# ok(False) or raises.
q() {
	local body
	body=$(api "$1") || return 1
	printf '%s' "$body" | python3 -I -c "
import json, sys
d = json.load(sys.stdin)
H = '$HOST'
def ok(c): sys.exit(0 if c else 1)
def row(ident):
    rs = [r for r in d['containers'] if r['host'] == H and r['identity'] == ident]
    return rs[0] if rs else None
def chk(name):
    rs = [c for c in d if c['name'] == name]
    return rs[0] if rs else None
def ours(name):
    return name.startswith(H + ':container:') or name == H + ':docker-daemon'
def show_checks(d):
    for c in d:
        if ours(c['name']):
            print('  ', c['name'], c['status'], c['last_result_at'], c['open_incident_id'], '|', c['message'])
def show_incidents(d):
    for i in d['items']:
        if ours(i['check']):
            print('  ', i['id'], i['check'], i['level'], i['opened_at'], i['resolved_at'], '|', i['message'])
$2"
}
# wait_for DESC SECONDS CMD...: polls CMD every 3s.
wait_for() {
	local desc=$1 secs=$2 start=$SECONDS
	shift 2
	until "$@" 2>/dev/null; do
		[ $((SECONDS - start)) -lt "$secs" ] || die "timed out after ${secs}s: $desc"
		sleep 3
	done
	log "ok: $desc ($((SECONDS - start))s)"
}
# must DESC CMD...: CMD must succeed now.
must() {
	local desc=$1
	shift
	"$@" || die "$desc"
	log "ok: $desc"
}
diagnose() {
	[ -n "$BASE" ] || return 0
	log "--- agent log (tail)"
	docker logs --tail 30 uptight-ci-agent 2>&1 | sed 's/^/  /' >&2 || true
	log "--- central log (warnings and errors, tail)"
	docker logs uptight-ci-central 2>&1 | grep -E '"level":"(WARN|ERROR)"' | tail -20 | sed 's/^/  /' >&2 || true
	log "--- containers inventory"
	q '/api/v1/inventory/containers?per_page=200' '
for r in d["containers"]:
    if r["host"] == H:
        print("  ", r["identity"], r["state"], r["verdict"], r["check"], r["status"], r["running"], r["total"], "|", r["message"])' >&2 || true
	log "--- checks"
	q /api/v1/checks 'show_checks(d)' >&2 || true
	log "--- incidents"
	q '/api/v1/incidents' 'show_incidents(d)' >&2 || true
}

C=$HOST:container
WEB=$C:uptight-ci-web-web
CRASH=$C:uptight-ci-crash
UNHEALTHY=$C:uptight-ci-unhealthy
DAEMON=$HOST:docker-daemon

# 1. The runtime.
wait_for "the agent enrolled and reports the runtime" 60 \
	q /api/v1/checks "c = chk('$DAEMON'); ok(c and c['status'] == 'up' and 'docker ' in c['message'])"
# 2. The crash loop, watched from the start so its warning is seen: a
# warning first (3 runs in 10m), then down (6 runs).
seen=
start=$SECONDS
while :; do
	st=$(api /api/v1/checks | python3 -I -c "
import json, sys
c = [c for c in json.load(sys.stdin) if c['name'] == '$CRASH']
print(c[0]['status'] + ' ' + c[0]['message'] if c else 'none')") || st=none
	case $st in
	warning*crash\ loop*)
		[ -n "$seen" ] || log "  $st"
		seen=warning
		;;
	down*crash\ loop*)
		[ "$seen" = warning ] || die "uptight-ci-crash went down without a warning first: $st"
		log "  $st"
		break
		;;
	esac
	[ $((SECONDS - start)) -lt 240 ] || die "timed out: uptight-ci-crash warning, then down (last: $st)"
	sleep 2
done
log "ok: uptight-ci-crash: a crash-loop warning, then down ($((SECONDS - start))s)"
must "uptight-ci-crash has an open incident" \
	q /api/v1/checks "c = chk('$CRASH'); ok(c['open_incident_id'])"

# 3. The other workloads.
wait_for "compose service $PROJECT/web: watched, up 2/2" 90 \
	q '/api/v1/inventory/containers?per_page=200' "r = row('$PROJECT/web'); ok(r and r['watched'] and r['verdict'] == 'watch'
    and r['check'] == '$WEB' and r['replicas'] == 2 and r['restart_policy'] == 'unless-stopped'
    and r['project'] == '$PROJECT' and r['service'] == 'web'
    and r['status'] == 'up' and r['running'] == 2 and r['total'] == 2 and r['message'].startswith('running 2/2'))"
wait_for "uptight-ci-unhealthy: watched, down unhealthy, an incident" 90 \
	q /api/v1/checks "c = chk('$UNHEALTHY'); ok(c and c['status'] == 'down' and c['message'].startswith('unhealthy')
    and c['open_incident_id'])"
must "uptight-ci-unhealthy's inventory row says unhealthy" \
	q '/api/v1/inventory/containers?per_page=200' "r = row('uptight-ci-unhealthy'); ok(r and r['watched']
    and r['health'] == 'unhealthy' and r['status'] == 'down')"
must "uptight-ci-norestart: waiting for approval, not watched" \
	q '/api/v1/inventory/containers?per_page=200' "r = row('uptight-ci-norestart'); ok(r and r['verdict'] == 'waiting'
    and not r['watched'] and r['check'] == '' and r['restart_policy'] == 'no')"
must "uptight-ci-norestart is in /api/v1/discovered, waiting" \
	q /api/v1/discovered "ok(any(i['kind'] == 'container' and i['identity'] == 'uptight-ci-norestart'
    and i['status'] == 'waiting' and '$HOST' in i['agents'] for i in d))"
must "no check for uptight-ci-norestart" \
	q /api/v1/checks "ok(not chk('$C:uptight-ci-norestart'))"
must "the --rm, compose run and agent containers are no items" \
	q '/api/v1/inventory/containers?per_page=200' "ids = [r['identity'] for r in d['containers'] if r['host'] == H]
ok('uptight-ci-rm' not in ids and 'uptight-ci-agent' not in ids and not any('run' in i for i in ids))"
agent_id=$(api /api/v1/checks | python3 -I -c "
import json, sys
print([c['agent_id'] for c in json.load(sys.stdin) if c['name'] == '$DAEMON'][0])")
must "they are counted as builtin (auto-remove, one-off, self)" \
	q "/api/v1/servers/$agent_id" "b = d['containers']['builtin_counts']; print('   builtin_counts:', b)
ok(b.get('container:auto-remove', 0) >= 1 and b.get('container:one-off', 0) >= 1 and b.get('container:self') == 1
    and d['containers']['check'] == '$DAEMON' and d['containers']['runtime'] == 'docker')"

# 4. The engine taken away: the agent again, without the socket.
before=$work/before.json
api /api/v1/checks >"$before"
log "restarting the agent without the Docker socket"
start_agent
wait_for "$DAEMON down, with an incident" 90 \
	q /api/v1/checks "c = chk('$DAEMON'); ok(c['status'] == 'down' and c['open_incident_id'] and 'socket' in c['message'])"
# From now on, the container checks get no result at all.
api /api/v1/checks >"$before"
api /api/v1/incidents >"$work/incidents-before.json"
log "waiting 45s (4 container check intervals) for results that must not come"
sleep 45
must "the container checks got no result, kept their status and raised nothing" \
	q /api/v1/checks "
b = {c['name']: c for c in json.load(open('$before'))}
bad = []
for n in ('$WEB', '$CRASH', '$UNHEALTHY'):
    c, p = chk(n), b[n]
    if (c['last_result_at'], c['status'], c['open_incident_id']) != (p['last_result_at'], p['status'], p['open_incident_id']):
        bad.append((n, p['last_result_at'], p['status'], c['last_result_at'], c['status'], c['message']))
    if c['message'].startswith('no data'):
        bad.append((n, c['message']))
print('  ', bad) if bad else None
ok(not bad)"
must "no incident opened for a container check" \
	q /api/v1/incidents "
old = {i['id'] for i in json.load(open('$work/incidents-before.json'))['items']}
new = [i for i in d['items'] if i['id'] not in old and i['check'].startswith('$C:')]
print('  ', new) if new else None
ok(not new and not any(i['message'].startswith('no data') for i in d['items'] if ours(i['check'])))"
must "$DAEMON is the one open incident of the engine" \
	q /api/v1/incidents "ok(len([i for i in d['items'] if i['check'] == '$DAEMON' and not i['resolved_at']]) == 1)"

# 5. The socket back: the runtime recovers, the container checks report.
log "restarting the agent with the Docker socket"
start_agent socket
wait_for "$DAEMON up again, its incident resolved" 90 \
	q /api/v1/checks "c = chk('$DAEMON'); ok(c['status'] == 'up' and not c['open_incident_id'])"
wait_for "web and unhealthy report again (web up 2/2, unhealthy down)" 60 \
	q /api/v1/checks "
b = {c['name']: c for c in json.load(open('$before'))}
ok(all(chk(n)['last_result_at'] > b[n]['last_result_at'] for n in ('$WEB', '$UNHEALTHY'))
    and chk('$WEB')['status'] == 'up' and chk('$WEB')['message'].startswith('running 2/2')
    and chk('$UNHEALTHY')['status'] == 'down')"
# The new agent process has not seen the crash loop's earlier runs: it must
# not report the container up (resolving the incident) while it counts the
# loop again. Until it reports again, and for at least 75s, the check stays
# down or a warning with its incident open.
crash_incident=$(python3 -I -c "
import json
print([c for c in json.load(open('$before')) if c['name'] == '$CRASH'][0]['open_incident_id'])")
start=$SECONDS
reported=
while :; do
	q /api/v1/checks "c = chk('$CRASH'); ok(c['status'] in ('down', 'warning') and c['open_incident_id'] == $crash_incident)" ||
		die "uptight-ci-crash was reported up, or its incident $crash_incident closed, after the agent restarted"
	if [ -z "$reported" ] && q /api/v1/checks "b = {c['name']: c for c in json.load(open('$before'))}
ok(chk('$CRASH')['last_result_at'] > b['$CRASH']['last_result_at'])"; then
		reported=$((SECONDS - start))
	fi
	[ -n "$reported" ] && [ $((SECONDS - start)) -ge 75 ] && break
	[ $((SECONDS - start)) -lt 180 ] || die "timed out: uptight-ci-crash reports again"
	sleep 3
done
must "uptight-ci-crash: reported again after ${reported}s, never up, incident $crash_incident open throughout" \
	q /api/v1/checks "c = chk('$CRASH'); print('  ', c['status'], '|', c['message']); ok(c['message'].startswith('crash loop'))"
must "the containers inventory has them again" \
	q '/api/v1/inventory/containers?per_page=200' "ok(all(row(i) and row(i)['watched'] for i in
    ('$PROJECT/web', 'uptight-ci-crash', 'uptight-ci-unhealthy')) and row('uptight-ci-norestart')['verdict'] == 'waiting')"

log "PASS"
