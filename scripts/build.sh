#!/bin/sh
# Builds ./uptight and ./uptight-agent for the build host's Linux architecture.
# go.mod needs Go >= 1.27, newer than the Go the Jenkins agents provide
# (1.20/1.22), so if the local toolchain is too old this fetches a pinned Go
# release once, verifies its checksum, and caches it.
#
# usage: scripts/build.sh VERSION
# SKIP_TESTS=1 skips go vet and the unit tests (the database tests need Docker
# and are skipped here in any case, via -short).
set -eu

VERSION=${1:-dev}
GO_VERSION=1.27.1
MIN_MINOR=27

cd "$(dirname "$0")/.."

go_minor() {
	# "go1.22.5" -> 22; prints 0 if unparseable
	# GOTOOLCHAIN=local: otherwise Go >= 1.21 auto-switches to the go.mod version just to answer this
	GOTOOLCHAIN=local "$1" env GOVERSION 2>/dev/null | sed -n 's/^go1\.\([0-9]*\).*/\1/p' | grep . || echo 0
}

GO=""
if command -v go >/dev/null 2>&1 && [ "$(go_minor go)" -ge "$MIN_MINOR" ]; then
	GO=go
else
	os=$(uname -s | tr '[:upper:]' '[:lower:]')
	case "$(uname -m)" in
		x86_64|amd64) arch=amd64 ;;
		aarch64|arm64) arch=arm64 ;;
		*) echo "build: unsupported arch $(uname -m)" >&2; exit 1 ;;
	esac
	# From https://go.dev/dl/?mode=json&include=all
	case "$os-$arch" in
		linux-amd64)  sum=63d339f0da5ab53635a56f2490a7984dfe12dfcff22ad749f63edaf590168445 ;;
		linux-arm64)  sum=3450b45a3f9ee8568792736a5c5e70a1f2e9b36c35a8f74958c03e51d7d92bec ;;
		darwin-amd64) sum=8f8f52c6649542cf027bbc9b9c68d1ec042f9f34808a40413f0b8b3f66f3caa4 ;;
		darwin-arm64) sum=ee215d57e0ec269c60cc9ceca68e6bda321ba9ee5afe24f4b0988703c2d87d12 ;;
		*) echo "build: no pinned Go for $os-$arch" >&2; exit 1 ;;
	esac

	cache=${XDG_CACHE_HOME:-$HOME/.cache}/uptight/go$GO_VERSION.$os-$arch
	if [ ! -x "$cache/go/bin/go" ]; then
		echo "build: local Go is older than 1.$MIN_MINOR; fetching go$GO_VERSION into $cache" >&2
		tmp=$(mktemp -d)
		trap 'rm -rf "$tmp"' EXIT
		tarball=go$GO_VERSION.$os-$arch.tar.gz
		curl -fsSL -o "$tmp/$tarball" "https://dl.google.com/go/$tarball"
		if command -v sha256sum >/dev/null 2>&1; then
			got=$(sha256sum "$tmp/$tarball" | cut -d' ' -f1)
		else
			got=$(shasum -a 256 "$tmp/$tarball" | cut -d' ' -f1)
		fi
		if [ "$got" != "$sum" ]; then
			echo "build: checksum mismatch for $tarball" >&2
			exit 1
		fi
		mkdir -p "$tmp/x"
		tar -C "$tmp/x" -xzf "$tmp/$tarball"
		rm -rf "$cache"
		mkdir -p "$(dirname "$cache")"
		mv "$tmp/x" "$cache"
	fi
	GO=$cache/go/bin/go
	# The Jenkins Go plugin exports GOROOT for its own (older) Go; left alone,
	# go1.27 would compile against that older standard library.
	export GOROOT=$cache/go
fi

echo "build: using $("$GO" env GOVERSION)" >&2
# Static binaries: they run on every Ubuntu release from 18.04 on.
export GOTOOLCHAIN=local CGO_ENABLED=0
if [ "${SKIP_TESTS:-0}" != 1 ]; then
	"$GO" vet ./...
	"$GO" test -short ./...
fi
# Always, SKIP_TESTS or not: no kind may need a newer agent than this
# release (kinds.Kind.MinAgent), or every agent built here would be gated
# out of it. Skipped for a VERSION that is not x.y.z (dev).
UPTIGHT_RELEASE_VERSION=$VERSION "$GO" test -count=1 -run '^TestMinAgentReleased$' ./internal/kinds/ >/dev/null || {
	UPTIGHT_RELEASE_VERSION=$VERSION "$GO" test -count=1 -run '^TestMinAgentReleased$' ./internal/kinds/ >&2
	exit 1
}
for cmd in uptight uptight-agent; do
	GOOS=linux "$GO" build -trimpath -ldflags "-s -w -X main.Version=$VERSION" -o "$cmd" "./cmd/$cmd"
done
