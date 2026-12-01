#!/bin/bash
# The end-to-end test of the released Docker images and compose file
# (deploy/release/: Dockerfile.uptight, Dockerfile.uptight-web,
# docker-init.sh, compose.yaml) on a real Docker Engine. It:
#   - builds both images twice from release files (the "previous" and the
#     current version; by default from this tree: central for the engine's
#     architecture, the web tree with npm ci --ignore-scripts), and checks
#     that each image's binary and web tree are the release files, its user
#     is not root and its OCI labels;
#   - starts compose.yaml at the previous version: init writes the secrets,
#     every service becomes healthy, central logs a setup_url, the login
#     and setup pages answer 200 (inside the web container and, unless
#     HOST_HTTP=0, on the host port), the secret files have their owners and
#     modes, and the CLI path of the docs works (uptight users setup-link);
#   - down, then up again without -v: the same secrets, the same database
#     login, the user made before;
#   - upgrades to the current version (a new image tag, as a release does):
#     healthy, the new version, the same secrets and data;
#   - with PRO_RELEASE and PRO_LICENSE_FILE: the -pro images, set-license,
#     UPTIGHT_EDITION=-pro (central logs the licensed edition), then back to
#     Community;
#   - unless HTTPS=0: the https profile (Caddy with its internal CA for
#     UPTIGHT_DOMAIN=localhost) after set-public-url: the web through Caddy,
#     and /agent/v1/ to central.
# Everything it makes is the compose project uptight-compose-test, images
# named uptight-compose-test/*, and (REGISTRY=1) the container
# uptight-compose-registry and buildx builder uptight-compose-test; all are
# removed at the start and the end (KEEP=1 leaves them).
#
# usage: scripts/check-compose.sh [run|clean]
# Environment:
#   DOCKER_HOST   the engine (default: the docker CLI's)
#   COMPOSE       the compose command (default: docker compose, else
#                 docker-compose), e.g. COMPOSE="colima ssh -- docker compose"
#   BUILDX        the buildx command (default: docker buildx), e.g.
#                 BUILDX="colima ssh -- docker buildx". COMPOSE and BUILDX
#                 must use DOCKER_HOST's engine and see this tree and WORK at
#                 the same paths; they get no environment from this script
#                 (compose reads WORK/env).
#   WORK          scratch directory (default build/check-compose in this tree)
#   RELEASE       a release context (uptight-linux-<arch>, web/, doc/LICENSE:
#                 see deploy/release/Dockerfile.uptight) for the current
#                 version, instead of building one from this tree
#   PREV_RELEASE  the same for the previous version (default: RELEASE's
#                 files, or this tree's, with central built as <v>-prev)
#   PRO_RELEASE, PRO_LICENSE_FILE
#                 a Pro release context and a license key it accepts (a
#                 test key, for the license public key that Pro binary was
#                 built with): also test the -pro images
#   REGISTRY=1    build PLATFORMS (default linux/amd64,linux/arm64) with a
#                 docker-container builder, push them to a local registry:2
#                 on 127.0.0.1:REGISTRY_PORT (default 5000) and run compose
#                 from there, instead of loading the engine's platform
#   HOST_HTTP=0   skip the checks through the published host port
#   HTTPS=0       skip the https profile
#   PORT_BASE     host ports PORT_BASE+0 (agents), +1 (web), +2 (Caddy
#                 http), +3 (Caddy https); default 18490
#   PULL=1        pull missing base images (otherwise a missing one fails)
#   KEEP=1        leave everything running at the end (then: clean)
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD

PROJECT=uptight-compose-test
IMG=uptight-compose-test
BUILDER=uptight-compose-test
REG_NAME=uptight-compose-registry
REG_PORT=${REGISTRY_PORT:-5000}
WORK=${WORK:-$ROOT/build/check-compose}
PORT_BASE=${PORT_BASE:-18490}
PORT_AGENT=$PORT_BASE
PORT_WEB=$((PORT_BASE + 1))
PORT_HTTP=$((PORT_BASE + 2))
PORT_HTTPS=$((PORT_BASE + 3))
VERSION=$(sed -n 's/^VERSION=//p' Makefile)
PREV_VERSION=$VERSION-prev
TAG=test-$VERSION
PREV_TAG=test-prev
COMPOSE_FILE=$ROOT/deploy/release/compose.yaml
PG_IMAGE=postgres:17-alpine
CADDY_IMAGE=caddy:2.10-alpine

log() { echo "check-compose: $*" >&2; }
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

buildx_cmd() {
	# shellcheck disable=SC2086
	${BUILDX:-docker buildx} "$@"
}

# dc runs compose on the test project with WORK/env.
dc() {
	compose_cmd -p "$PROJECT" -f "$COMPOSE_FILE" --env-file "$WORK/env" "$@"
}

clean() {
	if [ -f "$WORK/env" ]; then
		dc --profile https down -v --remove-orphans >/dev/null 2>&1 || true
	else
		local ids
		ids=$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")
		# shellcheck disable=SC2086
		[ -z "$ids" ] || docker rm -f -v $ids >/dev/null
		ids=$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")
		# shellcheck disable=SC2086
		[ -z "$ids" ] || docker volume rm $ids >/dev/null
		docker network rm "${PROJECT}_default" >/dev/null 2>&1 || true
	fi
	local imgs
	imgs=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "(^|/)$IMG/" || true)
	# shellcheck disable=SC2086
	[ -z "$imgs" ] || docker rmi -f $imgs >/dev/null 2>&1 || true
	docker rm -f -v "$REG_NAME" >/dev/null 2>&1 || true
	buildx_cmd rm "$BUILDER" >/dev/null 2>&1 || true
}

if [ "${1:-run}" = clean ]; then
	clean
	exit 0
fi
[ "${1:-run}" = run ] || {
	echo "usage: scripts/check-compose.sh [run|clean]" >&2
	exit 2
}

need="docker curl"
[ -n "${RELEASE:-}" ] || need="$need go npm rsync"
for c in $need; do
	command -v "$c" >/dev/null 2>&1 || {
		log "$c is needed"
		exit 2
	}
done
compose_cmd version >/dev/null 2>&1 || {
	log "no docker compose (set COMPOSE)"
	exit 2
}
buildx_cmd version >/dev/null 2>&1 || {
	log "no docker buildx (set BUILDX)"
	exit 2
}
if [ -n "${PRO_RELEASE:-}" ] || [ -n "${PRO_LICENSE_FILE:-}" ]; then
	{ [ -n "${PRO_RELEASE:-}" ] && [ -f "${PRO_LICENSE_FILE:-}" ]; } || {
		log "PRO_RELEASE and PRO_LICENSE_FILE go together"
		exit 2
	}
fi
case $(docker version --format '{{.Server.Arch}}') in
amd64 | x86_64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*)
	log "unsupported engine arch $(docker version --format '{{.Server.Arch}}')"
	exit 2
	;;
esac
images="$PG_IMAGE"
[ "${HTTPS:-1}" = 0 ] || images="$images $CADDY_IMAGE"
for img in $images; do
	if ! docker image inspect "$img" >/dev/null 2>&1; then
		[ "${PULL:-0}" = 1 ] || {
			log "image $img is not there; pull it or set PULL=1"
			exit 2
		}
		docker pull -q "$img" >/dev/null
	fi
done
log "$(docker version --format 'Docker {{.Server.Version}}'), linux/$arch, testing $VERSION"

clean
rm -rf "$WORK"
mkdir -p "$WORK"
: >"$WORK/env"
cleanup() {
	local st=$?
	if [ "${KEEP:-0}" = 1 ]; then
		log "KEEP=1: left running (web on http://localhost:$PORT_WEB); scripts/check-compose.sh clean removes it"
	else
		clean || true
	fi
	exit $st
}
trap cleanup EXIT

diagnose() {
	dc --profile https ps -a >&2 || true
	dc --profile https logs --no-color --tail 40 >&2 || true
}

# --- release contexts -------------------------------------------------------

if [ "${REGISTRY:-0}" = 1 ]; then
	PLATFORMS=${PLATFORMS:-linux/amd64,linux/arm64}
else
	PLATFORMS=linux/$arch
fi
plat_arches=$(echo "$PLATFORMS" | tr ',' '\n' | sed 's|^linux/||')

# build_central VERSION DIR builds central for every platform into DIR.
build_central() {
	local a
	for a in $plat_arches; do
		CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags "-s -w -X main.Version=$1" \
			-o "$2/uptight-linux-$a" ./cmd/uptight
	done
}

if [ -z "${RELEASE:-}" ]; then
	log "building the release files from this tree"
	RELEASE=$WORK/release
	mkdir -p "$RELEASE/doc" "$RELEASE/web"
	build_central "$VERSION" "$RELEASE"
	cp LICENSE "$RELEASE/doc/LICENSE"
	rsync -a --delete --exclude node_modules --exclude /public/dist web/ "$WORK/web-src/"
	(cd "$WORK/web-src" && npm ci --ignore-scripts --no-audit --no-fund >/dev/null &&
		npm run build >/dev/null && npm prune --omit=dev --no-audit --no-fund >/dev/null)
	for f in server.js package.json src views public node_modules; do
		cp -R "$WORK/web-src/$f" "$RELEASE/web/"
	done
fi
if [ -z "${PREV_RELEASE:-}" ]; then
	PREV_RELEASE=$WORK/release-prev
	mkdir -p "$PREV_RELEASE"
	cp -R "$RELEASE/doc" "$RELEASE/web" "$PREV_RELEASE/"
	if command -v go >/dev/null 2>&1 && [ -f go.mod ]; then
		build_central "$PREV_VERSION" "$PREV_RELEASE"
	else
		# No toolchain: the same binary under the previous tag.
		cp "$RELEASE"/uptight-linux-* "$PREV_RELEASE/"
	fi
fi
for d in "$RELEASE" "$PREV_RELEASE" ${PRO_RELEASE:+"$PRO_RELEASE"}; do
	for a in $plat_arches; do
		[ -f "$d/uptight-linux-$a" ] || die "$d has no uptight-linux-$a"
	done
	{ [ -f "$d/web/server.js" ] && [ -f "$d/doc/LICENSE" ]; } || die "$d has no web/server.js or doc/LICENSE"
done

# --- images -----------------------------------------------------------------

REGISTRY_PREFIX=$IMG
build_args=()
if [ "${REGISTRY:-0}" = 1 ]; then
	docker run -d --name "$REG_NAME" -p "127.0.0.1:$REG_PORT:5000" registry:2 >/dev/null ||
		die "could not start registry:2 (PULL it first)"
	buildx_cmd create --name "$BUILDER" --driver docker-container --driver-opt network=host >/dev/null
	REGISTRY_PREFIX=localhost:$REG_PORT/$IMG
	build_args=(--builder "$BUILDER" --platform "$PLATFORMS" --push)
else
	build_args=(--platform "$PLATFORMS" --load)
fi

revision=$(git rev-parse HEAD 2>/dev/null || echo unknown)

# build_images CONTEXT TAG VERSION EDITION
build_images() {
	local name
	for name in uptight uptight-web; do
		buildx_cmd build -q "${build_args[@]}" -f "$ROOT/deploy/release/Dockerfile.$name" \
			--build-context "release=$1" --build-arg "VERSION=$3" --build-arg "REVISION=$revision" \
			--build-arg "EDITION=$4" -t "$REGISTRY_PREFIX/$name:$2" "$ROOT" >/dev/null ||
			die "building $name:$2"
	done
	if [ "${REGISTRY:-0}" = 1 ]; then
		for name in uptight uptight-web; do
			docker pull -q "$REGISTRY_PREFIX/$name:$2" >/dev/null || die "pulling $name:$2 from the local registry"
		done
	fi
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum <"$1" | cut -d' ' -f1
	else
		shasum -a 256 <"$1" | cut -d' ' -f1
	fi
}

# check_images CONTEXT TAG VERSION LICENSES: the binary and web tree in the
# image are the release files (for every platform built), the users are not
# root, and the labels say the version and license.
check_images() {
	local a ref want got dir
	for a in $plat_arches; do
		ref=$REGISTRY_PREFIX/uptight:$2
		if [ "${REGISTRY:-0}" = 1 ]; then
			docker pull -q --platform "linux/$a" "$ref" >/dev/null || die "pulling $ref ($a)"
			docker pull -q --platform "linux/$a" "$REGISTRY_PREFIX/uptight-web:$2" >/dev/null || die "pulling uptight-web:$2 ($a)"
		fi
		dir=$WORK/out-$2-$a
		rm -rf "$dir"
		mkdir -p "$dir"
		id=$(docker create --platform "linux/$a" "$ref")
		docker cp -q "$id:/usr/local/bin/uptight" "$dir/uptight"
		docker rm "$id" >/dev/null
		want=$(sha256 "$1/uptight-linux-$a")
		got=$(sha256 "$dir/uptight")
		[ "$want" = "$got" ] || die "$ref ($a): /usr/local/bin/uptight is not $1/uptight-linux-$a"
		id=$(docker create --platform "linux/$a" "$REGISTRY_PREFIX/uptight-web:$2")
		docker cp -q "$id:/app" "$dir/app"
		docker rm "$id" >/dev/null
		diff -r -q "$1/web" "$dir/app" >/dev/null || die "uptight-web:$2 ($a): /app is not $1/web"
	done
	if [ "${REGISTRY:-0}" = 1 ]; then
		# Back to the engine's own platform, which compose runs.
		docker pull -q --platform "linux/$arch" "$REGISTRY_PREFIX/uptight:$2" >/dev/null
		docker pull -q --platform "linux/$arch" "$REGISTRY_PREFIX/uptight-web:$2" >/dev/null
	fi
	for name in uptight uptight-web; do
		ref=$REGISTRY_PREFIX/$name:$2
		got=$(docker image inspect -f '{{.Config.User}}|{{index .Config.Labels "org.opencontainers.image.version"}}|{{index .Config.Labels "org.opencontainers.image.licenses"}}|{{if .Config.Healthcheck}}hc{{end}}' "$ref")
		case $name in
		uptight) want="10001:10001|$3|$4|hc" ;;
		*) want="1000:1000|$3|$4|hc" ;;
		esac
		[ "$got" = "$want" ] || die "$ref: user|version|licenses|healthcheck is $got, want $want"
	done
}

log "building images ($PLATFORMS): $PREV_TAG, $TAG"
build_images "$PREV_RELEASE" "$PREV_TAG" "$PREV_VERSION" community
build_images "$RELEASE" "$TAG" "$VERSION" community
check_images "$PREV_RELEASE" "$PREV_TAG" "$PREV_VERSION" AGPL-3.0-or-later
check_images "$RELEASE" "$TAG" "$VERSION" AGPL-3.0-or-later
if [ -n "${PRO_RELEASE:-}" ]; then
	log "building images ($PLATFORMS): $TAG-pro"
	build_images "$PRO_RELEASE" "$TAG-pro" "$VERSION" pro
	check_images "$PRO_RELEASE" "$TAG-pro" "$VERSION" LicenseRef-Uptight-Commercial
fi

# --- compose ----------------------------------------------------------------

# write_env KEY=VALUE...: WORK/env for the next compose command.
write_env() {
	{
		echo "UPTIGHT_REGISTRY=$REGISTRY_PREFIX"
		echo "UPTIGHT_WEB_PORT=$PORT_WEB"
		echo "UPTIGHT_AGENT_PORT=$PORT_AGENT"
		echo "UPTIGHT_AGENT_BIND=127.0.0.1"
		echo "UPTIGHT_HTTP_PORT=$PORT_HTTP"
		echo "UPTIGHT_HTTPS_PORT=$PORT_HTTPS"
		printf '%s\n' "$@"
	} >"$WORK/env"
}

cid() {
	dc --profile https ps -a -q "$1"
}

# wait_healthy: init exited 0 and uptight and web are healthy.
wait_healthy() {
	local deadline=$((SECONDS + 240)) s u w id
	while :; do
		id=$(cid init)
		[ -n "$id" ] || die "no init container"
		s=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$id")
		case $s in
		"exited 0") ;;
		exited*) die "init exited: $s" ;;
		esac
		u=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$(cid uptight)" 2>/dev/null || true)
		w=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$(cid web)" 2>/dev/null || true)
		[ "$u $w" = "healthy healthy" ] && return 0
		[ $SECONDS -lt $deadline ] || die "not healthy after 240s: uptight=$u web=$w"
		sleep 2
	done
}

# status CONTAINER URL prints the last HTTP status the container's busybox
# wget gets for URL (0 when it got none).
status() {
	docker exec "$1" wget -q -S -T 10 -O /dev/null --no-check-certificate "$2" 2>&1 |
		awk '$1 ~ /^HTTP\// { s = $2 } END { print s + 0 }' || true
}

# up_and_check NAME: compose up, healthy, pages answer.
up_and_check() {
	dc up -d --quiet-pull >/dev/null 2>&1 || {
		dc up -d >&2 || true
		die "$1: compose up failed"
	}
	wait_healthy
	local web code
	web=$(cid web)
	for p in /auth/login /auth/setup /healthz; do
		code=$(status "$web" "http://127.0.0.1:8091$p")
		[ "$code" = 200 ] || die "$1: web $p answered $code inside the container"
	done
	if [ "${HOST_HTTP:-1}" = 1 ]; then
		code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:$PORT_WEB/auth/login" || true)
		[ "$code" = 200 ] || die "$1: http://127.0.0.1:$PORT_WEB/auth/login answered $code on the host (HOST_HTTP=0 skips this)"
		code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:$PORT_AGENT/healthz" || true)
		[ "$code" = 200 ] || die "$1: central's http://127.0.0.1:$PORT_AGENT/healthz answered $code on the host"
	fi
	log "$1: healthy, pages 200"
}

# etc_run CMD...: runs CMD as root with the etc volume at /e (in the
# current uptight image, which has sh, stat and sha256sum).
etc_run() {
	docker run --rm -u 0 --entrypoint sh --network none -v "${PROJECT}_etc:/e:ro" \
		"$(docker inspect -f '{{.Config.Image}}' "$(cid uptight)")" -c "$*"
}

secrets_sum() {
	etc_run 'cat /e/server.yaml /e/web.env /e/db_password | sha256sum'
}

has_user() {
	dc exec -T uptight uptight users list -q compose-test 2>/dev/null | grep -q compose-test
}

# 1. The previous version, first start.
write_env "UPTIGHT_VERSION=$PREV_TAG"
up_and_check "first start ($PREV_TAG)"
logs=$(dc logs --no-color uptight)
url=$(printf '%s\n' "$logs" | grep -o '"setup_url":"[^"]*"' | head -n 1 | sed 's/^"setup_url":"//; s/"$//') || true
case $url in
"http://localhost:$PORT_WEB/auth/setup#"?*) log "setup_url logged: ${url%%#*}#..." ;;
*) die "no setup_url for http://localhost:$PORT_WEB in central's log (got '$url')" ;;
esac
printf '%s\n' "$logs" | grep -q '"msg":"edition"' || die "central did not log its edition"
init_out=$(dc logs --no-color init)
printf '%s\n' "$init_out" | grep -q 'wrote db_password server.yaml config/uptight.yaml secrets.yaml web.env' ||
	die "init did not report the files it wrote: $init_out"
perms=$(etc_run 'stat -c "%n %u:%g %a" /e/db_password /e/server.yaml /e/web.env /e/secrets.yaml /e/config/uptight.yaml')
want="/e/db_password 70:70 400
/e/server.yaml 10001:10001 400
/e/web.env 1000:1000 400
/e/secrets.yaml 10001:10001 600
/e/config/uptight.yaml 10001:10001 640"
[ "$perms" = "$want" ] || die "secret files' owners and modes:
$perms
want:
$want"
etc_run 'grep -qx "listen: 0.0.0.0:8090" /e/server.yaml && grep -qx "public_url: http://localhost:'"$PORT_WEB"'" /e/server.yaml && grep -q "^database_url: postgres://uptight:[0-9a-f]\{32\}@db:5432/uptight" /e/server.yaml' ||
	die "server.yaml lacks the container edits"
sum1=$(secrets_sum)
link=$(dc exec -T uptight uptight users setup-link --admin compose-test 2>&1) || die "uptight users setup-link: $link"
has_user || die "the user made by setup-link is not listed"
log "secrets written with their owners and modes; uptight users setup-link works"

# 2. down and up again: the same secrets, database login and data.
dc down >/dev/null 2>&1 || die "compose down failed"
up_and_check "restart ($PREV_TAG)"
[ "$(secrets_sum)" = "$sum1" ] || die "the secrets changed across down and up"
has_user || die "the user is gone after down and up"
dc logs --no-color init | grep -q 'already set up; nothing changed' || die "init did not leave the files alone"
log "down and up: same secrets, same data"

# 3. Upgrade to the current version.
write_env "UPTIGHT_VERSION=$TAG"
up_and_check "upgrade ($PREV_TAG -> $TAG)"
v=$(dc exec -T uptight uptight version 2>&1 || true)
case $v in
*"$VERSION"*) case $v in *"$PREV_VERSION"*) die "still $PREV_VERSION after the upgrade: $v" ;; esac ;;
*) die "uptight version after the upgrade: $v" ;;
esac
[ "$(secrets_sum)" = "$sum1" ] || die "the secrets changed in the upgrade"
has_user || die "the user is gone after the upgrade"
log "upgrade: $VERSION, same secrets, same data"

# 4. Pro, then back to Community.
if [ -n "${PRO_RELEASE:-}" ]; then
	dc run --rm -T init set-license <"$PRO_LICENSE_FILE" >/dev/null 2>&1 || die "init set-license failed"
	etc_run 'stat -c "%u:%g %a" /e/license.key' | grep -qx '10001:10001 400' || die "license.key owner or mode"
	write_env "UPTIGHT_VERSION=$TAG" "UPTIGHT_EDITION=-pro"
	up_and_check "Pro ($TAG-pro)"
	img=$(docker inspect -f '{{.Config.Image}}' "$(cid uptight)")
	[ "$img" = "$REGISTRY_PREFIX/uptight:$TAG-pro" ] || die "Pro: uptight runs $img"
	ed=$(dc logs --no-color uptight | grep '"msg":"edition' | tail -n 1)
	case $ed in
	*'"edition":"community"'* | *'"edition":""'* | *Community*) die "Pro: central did not take the license: $ed" ;;
	*'"edition":"'*) log "Pro: ${ed}" ;;
	*) die "Pro: no edition line in central's log" ;;
	esac
	[ "$(secrets_sum)" = "$sum1" ] || die "the secrets changed in the switch to Pro"
	has_user || die "the user is gone after the switch to Pro"
	write_env "UPTIGHT_VERSION=$TAG"
	up_and_check "back to Community ($TAG)"
	has_user || die "the user is gone after the switch back to Community"
fi

# 5. The https profile, after set-public-url.
if [ "${HTTPS:-1}" = 1 ]; then
	pub=https://localhost:$PORT_HTTPS
	dc run --rm init set-public-url "$pub" >/dev/null 2>&1 || die "init set-public-url failed"
	etc_run "grep -qx 'public_url: $pub' /e/server.yaml" || die "set-public-url did not change server.yaml"
	write_env "UPTIGHT_VERSION=$TAG" "COMPOSE_PROFILES=https" "UPTIGHT_DOMAIN=localhost" \
		"UPTIGHT_PUBLIC_URL=$pub" "UPTIGHT_WEB_TRUST_PROXY=uniquelocal"
	dc up -d --quiet-pull >/dev/null 2>&1 || die "https: compose up failed"
	dc restart uptight >/dev/null 2>&1 || die "https: restarting uptight failed"
	wait_healthy
	caddy=$(cid caddy)
	# uptight-web follows central's new public_url within a minute (it then
	# serves https itself, and reads X-Forwarded-Proto from Caddy): the
	# login page through Caddy sets the __Host- cookie of https.
	deadline=$((SECONDS + 120))
	while :; do
		hdrs=$(docker exec "$caddy" wget -q -S -T 10 -O /dev/null --no-check-certificate https://localhost/auth/login 2>&1 || true)
		case $hdrs in
		*"HTTP/1.1 200"*"Set-Cookie: __Host-"*) break ;;
		esac
		[ $SECONDS -lt $deadline ] || die "https: Caddy's https://localhost/auth/login did not answer 200 with a __Host- cookie: $hdrs"
		sleep 3
	done
	# uptight-web now serves https on its own port too (the LAN trial's
	# setup), and its healthcheck's plain-http /healthz still answers.
	code=$(status "$(cid web)" "http://127.0.0.1:8091/healthz")
	[ "$code" = 200 ] || die "https: the web's plain-http /healthz answered $code with https on"
	if [ "${HOST_HTTP:-1}" = 1 ]; then
		code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "https://127.0.0.1:$PORT_WEB/auth/login" || true)
		[ "$code" = 200 ] || die "https: uptight-web's own https on port $PORT_WEB answered $code"
	fi
	# GET on a POST-only agent endpoint: 405 from central, not the web's page.
	code=$(status "$caddy" "https://localhost/agent/v1/push")
	[ "$code" = 405 ] || die "https: /agent/v1/push through Caddy answered $code, want central's 405"
	if [ "${HOST_HTTP:-1}" = 1 ]; then
		code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --resolve "localhost:$PORT_HTTPS:127.0.0.1" "https://localhost:$PORT_HTTPS/auth/login" || true)
		[ "$code" = 200 ] || die "https: https://localhost:$PORT_HTTPS/auth/login answered $code on the host"
	fi
	log "https profile: Caddy serves the web, agents reach central"
fi

log "PASS"
