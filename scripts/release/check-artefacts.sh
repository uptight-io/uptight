#!/bin/sh
# Checks release files before they are uploaded anywhere (CI's draft,
# the Pro staging bucket) and before the owner signs them.
#
# usage: scripts/release/check-artefacts.sh [--version V] [--keys LIST] [--upgrade-url URL] PATH...
#
# Always, over every file under PATH, and inside every .tar, .tar.gz, .tgz
# and .deb, recursively: fails on anything that looks like a secret, a file
# named *.key, an uptight-release private key, a PGP or PEM private key, or
# a license key (uptight-1.<payload>.<signature>). Nothing found is printed;
# only where.
#
# With --version, for every directory PATH:
#   - each Go release binary in it (uptight-agent-V-<os>-<arch>[.exe],
#     uptight-linux-<arch>, also stage/uptight-linux-<arch>, and the uptight
#     in each uptight-*-linux-<arch>.tar.gz) was built from the right main
#     package for its platform with go1.27.1, -trimpath, CGO_ENABLED=0, and
#     carries V (and, for agents, --keys and --upgrade-url when given);
#   - when it holds any agent, it holds all of the Makefile's AGENT_PLATFORMS;
#   - each .deb's binaries were checked by build-debs.sh; here, when dpkg-deb
#     is present, scripts/check-agent-deb.sh and check-web-deb.sh run again.
set -eu
PROG=check-artefacts
. "$(dirname "$0")/lib.sh"

VERSION=
KEYS=
URL=
while [ $# -gt 0 ]; do
	case $1 in
		--version) [ $# -ge 2 ] || die "--version needs a value"; VERSION=$2; shift 2 ;;
		--keys) [ $# -ge 2 ] || die "--keys needs a value"; KEYS=$2; shift 2 ;;
		--upgrade-url) [ $# -ge 2 ] || die "--upgrade-url needs a value"; URL=$2; shift 2 ;;
		-*) die "unknown option $1" ;;
		*) break ;;
	esac
done
[ $# -gt 0 ] || die "usage: check-artefacts.sh [--version V] [--keys LIST] [--upgrade-url URL] PATH..."
n=$#
i=0
while [ $i -lt $n ]; do
	p=$1
	shift
	[ -e "$p" ] || die "$p does not exist"
	set -- "$@" "$(abspath "$p")"
	i=$((i + 1))
done

reltool scan "$@"
note "no secrets in $*"

[ -n "$VERSION" ] || exit 0
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# shellcheck disable=SC2016 # $(AGENT_PLATFORMS) is make's
PLATFORMS=$(cd "$RELEASE_REPO" && printf 'print-platforms:\n\t@echo $(AGENT_PLATFORMS)\n' | make --no-print-directory -s -f Makefile -f - print-platforms)
for d in "$@"; do
	[ -d "$d" ] || continue
	set --
	for f in "$d"/uptight-agent-"$VERSION"-* "$d"/uptight-linux-* "$d"/stage/uptight-linux-*; do
		case $f in *.sig|*\*) continue ;; esac
		[ -f "$f" ] && set -- "$@" "$f"
	done
	for t in "$d"/uptight-*-linux-*.tar.gz; do
		[ -f "$t" ] || continue
		arch=${t%.tar.gz}
		arch=${arch##*-}
		mkdir -p "$TMP/$arch"
		member=$(tar -tzf "$t" | grep -E '^[^/]+/uptight$') || die "$(basename "$t") has no <dir>/uptight"
		tar -xzf "$t" -C "$TMP/$arch" "$member"
		mv "$TMP/$arch/$member" "$TMP/$arch/uptight-linux-$arch"
		set -- "$@" "$TMP/$arch/uptight-linux-$arch"
	done
	if ls "$d"/uptight-agent-"$VERSION"-* >/dev/null 2>&1; then
		for p in $PLATFORMS; do
			ext=
			[ "${p%/*}" = windows ] && ext=.exe
			[ -f "$d/uptight-agent-$VERSION-${p%/*}-${p#*/}$ext" ] || die "$d has no uptight-agent-$VERSION-${p%/*}-${p#*/}$ext"
		done
	fi
	if [ $# -gt 0 ]; then
		reltool checkbin -version "$VERSION" -keys "$KEYS" -url "$URL" -go go1.27.1 "$@"
		note "$# release binaries in $d are as built for $VERSION"
	fi
	if command -v dpkg-deb >/dev/null 2>&1; then
		for deb in "$d"/uptight-agent_*.deb "$d"/*/uptight-agent_*.deb; do
			[ ! -f "$deb" ] || "$RELEASE_REPO/scripts/check-agent-deb.sh" "$deb"
		done
		for deb in "$d"/uptight-web_*.deb "$d"/*/uptight-web_*.deb; do
			[ ! -f "$deb" ] || "$RELEASE_REPO/scripts/check-web-deb.sh" "$deb"
		done
	fi
done
