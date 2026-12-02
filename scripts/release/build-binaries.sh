#!/bin/sh
# Builds every Community release file of one version, reproducibly: the
# same tag gives byte-identical files on CI (Linux) and on the owner's Mac.
#
# usage: scripts/release/build-binaries.sh [-o OUTDIR] VERSION
#        scripts/release/build-binaries.sh --go     (prints the path of a go1.27.1)
#
# OUTDIR (default build/release/VERSION; it must not exist or be empty)
# receives the files to publish, flat:
#   uptight-agent-V-<os>-<arch>[.exe]   the agents of every AGENT_PLATFORMS
#                                       entry in the Makefile (10)
#   uptight-V-linux-{amd64,arm64}.tar.gz central: uptight, its systemd unit,
#                                       the templates and examples, LICENSE
#                                       and THIRD_PARTY_NOTICES
#   uptight-web-V.tar.gz                the web UI tree, built and pruned
#   uptight-agent.service, com.uptight.agent.plist, uptight_agent (rc.d),
#   install.ps1, agent.example.yaml     the agent's install extras
#   THIRD_PARTY_NOTICES                 Go modules, Go and npm packages
#   SHA256SUMS                          of the files above
# and, under OUTDIR/stage/, what the packages and images are built from:
#   uptight-linux-{amd64,arm64}         central (the binary in the tarball)
#   uptight-web/                        the web tree (the one in the tarball)
#
# Environment:
#   RELEASE_PUBKEY     the release key list compiled into the agents
#                      (default: dist/keys/release-ed25519.pub)
#   AGENT_UPGRADE_URL  where agents download releases
#                      (default: https://downloads.uptight.io/uptight-agent)
#   SOURCE_DATE_EPOCH  mtime of every archive entry (default: the time of
#                      the checked-out commit)
#   GO                 a go1.27.1 to use (default: go if it is go1.27.1,
#                      else the cached or a freshly fetched pinned copy)
#   SKIP_WEB=1         skips the web tree (tests only: no web tarball)
#
# Reproducibility rests on: a clean checkout of the tag (Go stamps the
# commit and whether the tree is modified), exactly go1.27.1 with
# GOTOOLCHAIN=local and GOENV=off (no go env -w settings, GOAMD64 and the
# like unset), -trimpath, CGO_ENABLED=0, and archives written by
# scripts/release/reltool.go (sorted, owner root, fixed mtimes, gzip with
# no name or time).
set -eu

GO_VERSION=1.27.1
DEFAULT_UPGRADE_URL=https://downloads.uptight.io/uptight-agent
SELFUPDATE_PKG=uptight.io/uptight/internal/agent/selfupdate

cd "$(dirname "$0")/../.."
REPO=$(pwd)

die() { echo "build-binaries: $*" >&2; exit 1; }

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

# pinned_go prints the path of a go$GO_VERSION binary: $GO, go on PATH, the
# copy scripts/build.sh caches, or a fresh download checked against the
# same pinned checksums as scripts/build.sh.
pinned_go() {
	unset GOROOT
	want=go$GO_VERSION
	if [ -n "${GO:-}" ]; then
		got=$(GOTOOLCHAIN=local GOENV=off "$GO" env GOVERSION 2>/dev/null) || die "GO=$GO does not run"
		[ "$got" = "$want" ] || die "GO=$GO is $got, not $want"
		command -v "$GO"
		return
	fi
	if command -v go >/dev/null 2>&1 && [ "$(GOTOOLCHAIN=local GOENV=off go env GOVERSION 2>/dev/null)" = "$want" ]; then
		command -v go
		return
	fi
	os=$(uname -s | tr '[:upper:]' '[:lower:]')
	case "$(uname -m)" in
		x86_64|amd64) arch=amd64 ;;
		aarch64|arm64) arch=arm64 ;;
		*) die "no pinned Go for $(uname -m)" ;;
	esac
	# From https://go.dev/dl/?mode=json&include=all (as in scripts/build.sh)
	case "$os-$arch" in
		linux-amd64)  sum=63d339f0da5ab53635a56f2490a7984dfe12dfcff22ad749f63edaf590168445 ;;
		linux-arm64)  sum=3450b45a3f9ee8568792736a5c5e70a1f2e9b36c35a8f74958c03e51d7d92bec ;;
		darwin-amd64) sum=8f8f52c6649542cf027bbc9b9c68d1ec042f9f34808a40413f0b8b3f66f3caa4 ;;
		darwin-arm64) sum=ee215d57e0ec269c60cc9ceca68e6bda321ba9ee5afe24f4b0988703c2d87d12 ;;
		*) die "no pinned Go for $os-$arch" ;;
	esac
	cache=${XDG_CACHE_HOME:-$HOME/.cache}/uptight/go$GO_VERSION.$os-$arch
	if [ ! -x "$cache/go/bin/go" ]; then
		echo "build-binaries: fetching $want into $cache" >&2
		tmp=$(mktemp -d)
		tarball=$want.$os-$arch.tar.gz
		curl -fsSL -o "$tmp/$tarball" "https://dl.google.com/go/$tarball" || { rm -rf "$tmp"; die "cannot download $tarball"; }
		got=$(sha256 "$tmp/$tarball" | cut -d' ' -f1)
		[ "$got" = "$sum" ] || { rm -rf "$tmp"; die "checksum mismatch for $tarball"; }
		mkdir -p "$tmp/x"
		tar -C "$tmp/x" -xzf "$tmp/$tarball"
		rm -rf "$cache"
		mkdir -p "$(dirname "$cache")"
		mv "$tmp/x" "$cache"
		rm -rf "$tmp"
	fi
	got=$(GOTOOLCHAIN=local GOENV=off "$cache/go/bin/go" env GOVERSION) || die "the cached Go in $cache does not run"
	[ "$got" = "$want" ] || die "the cached Go in $cache is $got, not $want"
	echo "$cache/go/bin/go"
}

if [ "${1:-}" = --go ]; then
	pinned_go
	exit 0
fi

OUT=
while [ $# -gt 0 ]; do
	case $1 in
		-o) [ $# -ge 2 ] || die "-o needs a directory"; OUT=$2; shift 2 ;;
		-*) die "unknown option $1" ;;
		*) break ;;
	esac
done
[ $# -eq 1 ] || die "usage: build-binaries.sh [-o OUTDIR] VERSION"
VERSION=$1
echo "$VERSION" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' || die "VERSION $VERSION is not x.y.z"

if [ -z "${RELEASE_PUBKEY:-}" ]; then
	[ -f dist/keys/release-ed25519.pub ] ||
		die "dist/keys/release-ed25519.pub is missing (see dist/keys/README); for a test build set RELEASE_PUBKEY"
	RELEASE_PUBKEY=$(tr -d '\n' <dist/keys/release-ed25519.pub)
fi
# One to three base64 Ed25519 keys (44 characters each), comma-separated:
# what selfupdate.ParsePublicKeys accepts, so no agent is built unable to
# update itself.
echo "$RELEASE_PUBKEY" | grep -Eqx '[A-Za-z0-9+/]{43}=(,[A-Za-z0-9+/]{43}=){0,2}' ||
	die "RELEASE_PUBKEY is not one to three base64 Ed25519 public keys separated by commas"
AGENT_UPGRADE_URL=${AGENT_UPGRADE_URL:-$DEFAULT_UPGRADE_URL}
case $AGENT_UPGRADE_URL in
	https://*|http://*) ;;
	*) die "AGENT_UPGRADE_URL $AGENT_UPGRADE_URL is not a URL" ;;
esac
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(git -C "$REPO" log -1 --format=%ct) || die "set SOURCE_DATE_EPOCH (not a git checkout)"
fi
echo "$SOURCE_DATE_EPOCH" | grep -Eqx '[0-9]+' || die "SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH is not a number"
export SOURCE_DATE_EPOCH

# The Makefile is the one list of agent platforms.
# shellcheck disable=SC2016 # $(AGENT_PLATFORMS) is make's
PLATFORMS=$(printf 'print-platforms:\n\t@echo $(AGENT_PLATFORMS)\n' | make --no-print-directory -s -f Makefile -f - print-platforms)
[ -n "$PLATFORMS" ] || die "no AGENT_PLATFORMS in the Makefile"

OUT=${OUT:-build/release/$VERSION}
if [ -d "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then
	case $OUT in
		build/release/*) rm -rf "$OUT" ;;
		*) die "$OUT is not empty" ;;
	esac
fi
mkdir -p "$OUT/stage"
OUT=$(cd "$OUT" && pwd)
STAGE=$OUT/stage

GO=$(pinned_go)
# Nothing from the environment or `go env -w` may change the output.
unset GOROOT GOFLAGS GOAMD64 GOARM GOARM64 GO386 GOMIPS GOMIPS64 GOPPC64 GORISCV64 GOWASM GOEXPERIMENT GOFIPS140 GODEBUG CC CXX
export GOTOOLCHAIN=local GOENV=off CGO_ENABLED=0 GO
GOROOT=$("$GO" env GOROOT)
export GOROOT
PATH=$(dirname "$GO"):$PATH
export PATH
echo "build-binaries: $VERSION with $("$GO" env GOVERSION), SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" >&2
if [ -n "$(GIT_OPTIONAL_LOCKS=0 git -C "$REPO" status --porcelain 2>/dev/null)" ]; then
	echo "build-binaries: warning: the tree has uncommitted changes (vcs.modified=true); a release is built from a clean checkout of its tag" >&2
fi

reltool() { "$GO" run "$REPO/scripts/release/reltool.go" "$@"; }

# Agents: the flags of `make build-agents`, into OUTDIR instead of bin/agents.
AGENT_LDFLAGS="-s -w -X main.Version=$VERSION -X $SELFUPDATE_PKG.ReleaseKey=$RELEASE_PUBKEY -X $SELFUPDATE_PKG.DefaultBaseURL=$AGENT_UPGRADE_URL"
for p in $PLATFORMS; do
	os=${p%/*}
	arch=${p#*/}
	ext=
	[ "$os" = windows ] && ext=.exe
	out=$OUT/uptight-agent-$VERSION-$os-$arch$ext
	echo "build $(basename "$out")" >&2
	GOOS=$os GOARCH=$arch GOARM=7 "$GO" build -trimpath -ldflags "$AGENT_LDFLAGS" -o "$out" ./cmd/uptight-agent
done

# Central, linux only (as scripts/build.sh builds it for the packages).
for arch in amd64 arm64; do
	echo "build uptight-linux-$arch" >&2
	GOOS=linux GOARCH=$arch "$GO" build -trimpath -ldflags "-s -w -X main.Version=$VERSION" -o "$STAGE/uptight-linux-$arch" ./cmd/uptight
done

reltool checkbin -version "$VERSION" -keys "$RELEASE_PUBKEY" -url "$AGENT_UPGRADE_URL" -go "go$GO_VERSION" \
	"$OUT"/uptight-agent-"$VERSION"-* "$STAGE"/uptight-linux-*

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# The web tree: built with its dev dependencies, which are then pruned. No
# install scripts run. npm's hidden lockfile depends on the npm version, so
# it is dropped (npm works without it).
WEB=
if [ "${SKIP_WEB:-0}" != 1 ]; then
	command -v npm >/dev/null 2>&1 || die "npm is needed for the web tree (or SKIP_WEB=1)"
	echo "build the web tree with node $(node --version), npm $(npm --version)" >&2
	mkdir -p "$TMP/webbuild"
	(cd web && cp -Rp server.js package.json package-lock.json src views assets scripts "$TMP/webbuild/")
	[ ! -d web/public ] || cp -Rp web/public "$TMP/webbuild/"
	rm -rf "$TMP/webbuild/public/dist"
	(
		cd "$TMP/webbuild"
		npm ci --ignore-scripts --no-audit --no-fund --loglevel=error >&2
		npm run build >&2
		npm prune --omit=dev --ignore-scripts --no-audit --no-fund --loglevel=error >&2
	)
	WEB=$STAGE/uptight-web
	mkdir -p "$WEB"
	(cd "$TMP/webbuild" && cp -Rp server.js package.json package-lock.json src views public node_modules "$WEB/")
	rm -f "$WEB/node_modules/.package-lock.json"
	cp deploy/web.env.example deploy/uptight-web.service LICENSE "$WEB/"
fi

if [ -n "$WEB" ]; then
	scripts/release/notices.sh -o "$OUT/THIRD_PARTY_NOTICES" -w "$WEB" ./cmd/uptight ./cmd/uptight-agent
	cp "$OUT/THIRD_PARTY_NOTICES" "$WEB/"
	reltool tar -C "$WEB" -o "$OUT/uptight-web-$VERSION.tar.gz" -mtime "$SOURCE_DATE_EPOCH" -prefix "uptight-web-$VERSION/"
else
	scripts/release/notices.sh -o "$OUT/THIRD_PARTY_NOTICES" ./cmd/uptight ./cmd/uptight-agent
fi

for arch in amd64 arm64; do
	d=$TMP/uptight-$VERSION-linux-$arch
	mkdir -p "$d/examples"
	cp "$STAGE/uptight-linux-$arch" "$d/uptight"
	cp deploy/uptight.service LICENSE "$OUT/THIRD_PARTY_NOTICES" dist/templates/* "$d/"
	cp -Rp examples/config "$d/examples/"
	reltool tar -C "$d" -o "$OUT/uptight-$VERSION-linux-$arch.tar.gz" -mtime "$SOURCE_DATE_EPOCH" -prefix "uptight-$VERSION-linux-$arch/"
done

cp deploy/uptight-agent.service deploy/macos/com.uptight.agent.plist deploy/freebsd/uptight_agent \
	deploy/windows/install.ps1 deploy/agent.example.yaml "$OUT/"
chmod 0644 "$OUT"/uptight-agent.service "$OUT"/com.uptight.agent.plist "$OUT"/install.ps1 "$OUT"/agent.example.yaml
chmod 0755 "$OUT"/uptight_agent "$OUT"/uptight-agent-"$VERSION"-*

(cd "$OUT" && find . -maxdepth 1 -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do sha256 "$f"; done) >"$OUT/SHA256SUMS.tmp"
mv "$OUT/SHA256SUMS.tmp" "$OUT/SHA256SUMS"
# For build-debs.sh: what this tree was built as.
echo "$VERSION" >"$STAGE/VERSION"
echo "$SOURCE_DATE_EPOCH" >"$STAGE/SOURCE_DATE_EPOCH"
echo "build-binaries: $VERSION in $OUT" >&2
