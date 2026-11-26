#!/bin/sh
# Checks the agent's container watching against a real Docker Engine, in
# the agent alone (scripts/check-containers.sh is the end-to-end test with
# central): TestContainersRealDocker
# starts a compose-labelled service of two replicas (with an env secret and
# a basicauth label that must never leave the agent), an unhealthy
# container, a crash loop, a container the kernel kills for memory and
# Docker restarts, an exited one, a --rm one and a compose run one-off, all
# named uptight-it-<pid>-*, watches them for up to 90s and removes them.
#
# usage: scripts/check-containers-agent.sh [SOCKET]
#   SOCKET  the engine's unix socket; default: the path of DOCKER_HOST when
#           it is unix://..., else /var/run/docker.sock
# Environment:
#   UPTIGHT_TEST_DOCKER_IMAGE  an image with sh, sleep and tail (debian:12)
#   PULL=1                     pull the image when it is missing (otherwise
#                              nothing is pulled and a missing image fails)
set -eu

cd "$(dirname "$0")/.."

sock=${1:-}
if [ -z "$sock" ]; then
	case "${DOCKER_HOST:-}" in
		"") sock=/var/run/docker.sock ;;
		unix://*) sock=${DOCKER_HOST#unix://} ;;
		*)
			echo "check-containers-agent: DOCKER_HOST=$DOCKER_HOST is not a unix socket; pass the socket path" >&2
			exit 2
			;;
	esac
fi
if [ ! -S "$sock" ]; then
	echo "check-containers-agent: no socket at $sock" >&2
	exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
	echo "check-containers-agent: the docker CLI is needed" >&2
	exit 2
fi
docker() { command docker --host "unix://$sock" "$@"; }

image=${UPTIGHT_TEST_DOCKER_IMAGE:-debian:12}
if ! docker image inspect "$image" >/dev/null 2>&1; then
	if [ "${PULL:-0}" != 1 ]; then
		echo "check-containers-agent: image $image is not there; pull it or set PULL=1" >&2
		exit 2
	fi
	docker pull -q "$image" >/dev/null
fi
echo "check-containers-agent: $(docker version --format 'Docker {{.Server.Version}} (API {{.Server.APIVersion}}, min {{.Server.MinAPIVersion}})') at $sock, image $image" >&2

out=$(mktemp)
trap 'rm -f "$out"' EXIT
status=0
UPTIGHT_TEST_DOCKER_SOCKET=$sock UPTIGHT_TEST_DOCKER_IMAGE=$image \
	go test -count=1 -v -run '^TestContainersRealDocker$' ./internal/agent/ >"$out" 2>&1 || status=$?
cat "$out"
if [ "$status" -ne 0 ]; then
	exit "$status"
fi
# A skip is a failure here: the point is to run against the engine.
if ! grep -q -- '--- PASS: TestContainersRealDocker' "$out"; then
	echo "check-containers-agent: TestContainersRealDocker did not run" >&2
	exit 1
fi
