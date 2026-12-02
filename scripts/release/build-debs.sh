#!/bin/sh
# Builds the release's Debian packages from the files build-binaries.sh
# made: one universal set for every Ubuntu (18.04 and later) and Debian
# release, built in the pinned ubuntu:18.04 so the oldest supported dpkg
# and debhelper read them.
#
# usage: scripts/release/build-debs.sh [--docker] [-o OUTDIR] VERSION ARTEFACTS
#   ARTEFACTS  the OUTDIR of build-binaries.sh for VERSION
#   OUTDIR     default ARTEFACTS/debs; it must not exist or be empty
#   --docker   runs in the pinned ubuntu:18.04 (otherwise this must be
#              that system, with debhelper and dpkg-dev installed)
# Environment:
#   ARCHIVE_KEYRING    the apt key for uptight-archive-keyring
#                      (default: dist/keys/uptight-archive-keyring.gpg)
#   SOURCE_DATE_EPOCH  default: the one build-binaries.sh used
#
# OUTDIR receives (V = VERSION):
#   uptight_V-0uptight1_{amd64,arm64}.deb
#   uptight-agent_V-0uptight1_{amd64,arm64,armhf}.deb
#   uptight-web_V-0uptight1_all.deb
#   uptight-archive-keyring_<K>_all.deb   (K: dist/keyring/debian/changelog)
#
# How: dpkg-buildpackage builds uptight and uptight-agent from
# dist/ubuntu-18.04/debian for this container's architecture, uptight-web
# from dist/web-ubuntu-22.04/debian with the prebuilt web tree, and the
# keyring from dist/keyring/debian. Then repack-deb.sh makes every
# architecture's uptight and uptight-agent from that build by swapping the
# binary, the build's own architecture included, so the result does not
# depend on the host (CI's amd64, the Mac's arm64 colima). Every staged
# file's mtime is SOURCE_DATE_EPOCH, and the changelog's date too.
set -eu
PROG=build-debs
. "$(dirname "$0")/lib.sh"

if [ "${1:-}" = --docker ] && [ "${RELEASE_IN_DOCKER:-0}" != 1 ]; then
	shift
	in_docker "$UBUNTU_1804_IMAGE" \
		"apt-get update -qq && apt-get install -y -qq --no-install-recommends debhelper dpkg-dev" \
		"$RELEASE_REPO/scripts/release/build-debs.sh" "$@"
	exit
fi
[ "${1:-}" != --docker ] || shift

OUT=
while [ $# -gt 0 ]; do
	case $1 in
		-o) [ $# -ge 2 ] || die "-o needs a directory"; OUT=$2; shift 2 ;;
		-*) die "unknown option $1" ;;
		*) break ;;
	esac
done
[ $# -eq 2 ] || die "usage: build-debs.sh [--docker] [-o OUTDIR] VERSION ARTEFACTS"
VERSION=$1
ART=$(cd "$2" && pwd) || die "no directory $2"
OUT=$(abspath "${OUT:-$ART/debs}")
[ -f "$ART/stage/VERSION" ] || die "$ART is not the output of build-binaries.sh (no stage/VERSION)"
[ "$(cat "$ART/stage/VERSION")" = "$VERSION" ] || die "$ART was built as $(cat "$ART/stage/VERSION"), not $VERSION"
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(cat "$ART/stage/SOURCE_DATE_EPOCH")}
export SOURCE_DATE_EPOCH

# shellcheck disable=SC1091
OS=$(. /etc/os-release 2>/dev/null && echo "$ID $VERSION_ID") || OS=unknown
[ "$OS" = "ubuntu 18.04" ] || [ "${RELEASE_ANY_HOST:-0}" = 1 ] ||
	die "release packages are built on Ubuntu 18.04 (this is $OS); use --docker"
for t in dpkg-buildpackage dh dpkg-deb; do
	command -v "$t" >/dev/null 2>&1 || die "$t is needed (apt-get install debhelper dpkg-dev)"
done

KEYRING=${ARCHIVE_KEYRING:-$RELEASE_REPO/dist/keys/uptight-archive-keyring.gpg}
[ -f "$KEYRING" ] || die "no apt keyring at $KEYRING (see dist/keys/README); for a test build set ARCHIVE_KEYRING"

if [ -d "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then
	die "$OUT is not empty"
fi
mkdir -p "$OUT"

DEBVER=$VERSION-0uptight1
HOST=$(dpkg --print-architecture)
case $HOST in amd64|arm64) ;; *) die "build host architecture $HOST is not amd64 or arm64" ;; esac
goarch() {
	case $1 in armhf) echo arm ;; *) echo "$1" ;; esac
}
need() { [ -e "$1" ] || die "missing $1"; }
need "$ART/THIRD_PARTY_NOTICES"
for a in amd64 arm64; do need "$ART/stage/uptight-linux-$a"; done
for a in amd64 arm64 armhf; do need "$ART/uptight-agent-$VERSION-linux-$(goarch $a)"; done
need "$ART/stage/uptight-web/server.js"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
REPO=$RELEASE_REPO

# normalize sets every mtime under $1 to SOURCE_DATE_EPOCH.
normalize() { find "$1" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +; }

# docs adds THIRD_PARTY_NOTICES to a package's /usr/share/doc (staged copy
# of debian/ only).
docs() { echo THIRD_PARTY_NOTICES >>"$1/debian/$2.docs"; }

# The keyring this release ships (its own version, from its changelog).
KEYRING_VERSION=$(dpkg-parsechangelog -l "$REPO/dist/keyring/debian/changelog" -SVersion)
[ -n "$KEYRING_VERSION" ] || die "cannot read the version of dist/keyring/debian/changelog"

# keyring_dep DIR PACKAGE...: in the staged debian/control only, every
# PACKAGE Depends on uptight-archive-keyring (>= KEYRING_VERSION), so apt
# keeps a host's copy of the repository key current. dist/ stays without
# it: `make ubuntu` packages are for repositories that do not carry the
# keyring package.
keyring_dep() {
	_ctl=$1/debian/control
	shift
	awk -v pkgs=" $* " -v dep="uptight-archive-keyring (>= $KEYRING_VERSION)" '
		/^Package: / { pkg = $2 }
		/^$/ { pkg = "" }
		/^Depends: / && index(pkgs, " " pkg " ") {
			if (index($0, "${misc:Depends}") == 0) { print "build-debs: " pkg ": Depends has no ${misc:Depends}" > "/dev/stderr"; exit 1 }
			sub(/\$\{misc:Depends\}/, dep ", ${misc:Depends}"); n++
		}
		{ print }
		END { if (n != split(pkgs, _, " ")) { print "build-debs: not every package has a Depends line" > "/dev/stderr"; exit 1 } }
	' "$_ctl" >"$_ctl.new" || die "cannot add the keyring to $_ctl"
	mv "$_ctl.new" "$_ctl"
}

# uptight and uptight-agent, for the build host's architecture.
src=$TMP/uptight/uptight-$VERSION
mkdir -p "$src"
cp -Rp "$REPO/dist/ubuntu-18.04/debian" "$src/"
keyring_dep "$src" uptight uptight-agent
"$REPO/dist/makeChangelog.sh" uptight "$DEBVER" "$VERSION" >"$src/debian/changelog"
cp -Rp "$REPO"/dist/templates/* "$src/"
cp -Rp "$REPO/examples/config" "$src/examples"
cp "$REPO/deploy/agent.example.yaml" "$ART/THIRD_PARTY_NOTICES" "$src/"
cp "$ART/stage/uptight-linux-$HOST" "$src/uptight"
cp "$ART/uptight-agent-$VERSION-linux-$HOST" "$src/uptight-agent"
chmod 0755 "$src/uptight" "$src/uptight-agent"
docs "$src" uptight
docs "$src" uptight-agent
normalize "$src"
(cd "$src" && dpkg-buildpackage -us -uc -b -d >"$TMP/uptight.log" 2>&1) || { cat "$TMP/uptight.log" >&2; die "dpkg-buildpackage failed for uptight"; }

# uptight-web, Architecture: all, from the prebuilt tree.
src=$TMP/web/uptight-web-$VERSION
mkdir -p "$src"
cp -Rp "$REPO/dist/web-ubuntu-22.04/debian" "$src/"
keyring_dep "$src" uptight-web
"$REPO/dist/makeChangelog.sh" uptight-web "$DEBVER" "$VERSION" >"$src/debian/changelog"
cp -Rp "$ART/stage/uptight-web/." "$src/"
docs "$src" uptight-web
normalize "$src"
(cd "$src" && dpkg-buildpackage -us -uc -b -d >"$TMP/web.log" 2>&1) || { cat "$TMP/web.log" >&2; die "dpkg-buildpackage failed for uptight-web"; }

# uptight-archive-keyring: its own version and date (its changelog), so
# every release rebuilds the same package until the key changes.
src=$TMP/keyring/uptight-archive-keyring
mkdir -p "$src"
cp -Rp "$REPO/dist/keyring/debian" "$src/"
cp "$KEYRING" "$src/uptight-archive-keyring.gpg"
KEYRING_EPOCH=$(cd "$src" && dpkg-parsechangelog -STimestamp)
(
	SOURCE_DATE_EPOCH=$KEYRING_EPOCH
	normalize "$src"
	cd "$src" && dpkg-buildpackage -us -uc -b -d >"$TMP/keyring.log" 2>&1
) || { cat "$TMP/keyring.log" >&2; die "dpkg-buildpackage failed for uptight-archive-keyring"; }

# Every architecture from the one build.
for a in amd64 arm64; do
	"$REPO/scripts/release/repack-deb.sh" --arch "$a" --replace "usr/bin/uptight=$ART/stage/uptight-linux-$a" \
		"$TMP/uptight/uptight_${DEBVER}_$HOST.deb" "$OUT/" >/dev/null
done
for a in amd64 arm64 armhf; do
	"$REPO/scripts/release/repack-deb.sh" --arch "$a" --replace "usr/bin/uptight-agent=$ART/uptight-agent-$VERSION-linux-$(goarch "$a")" \
		"$TMP/uptight/uptight-agent_${DEBVER}_$HOST.deb" "$OUT/" >/dev/null
done
cp "$TMP/web/uptight-web_${DEBVER}_all.deb" "$TMP"/keyring/uptight-archive-keyring_*_all.deb "$OUT/"

for a in amd64 arm64 armhf; do
	"$REPO/scripts/check-agent-deb.sh" "$OUT/uptight-agent_${DEBVER}_$a.deb"
done
"$REPO/scripts/check-web-deb.sh" "$OUT/uptight-web_${DEBVER}_all.deb"
# The swapped binaries are the release's, byte for byte.
for a in amd64 arm64; do
	dpkg-deb --fsys-tarfile "$OUT/uptight_${DEBVER}_$a.deb" | tar -xO ./usr/bin/uptight | cmp -s - "$ART/stage/uptight-linux-$a" ||
		die "uptight_${DEBVER}_$a.deb does not hold uptight-linux-$a"
done
for a in amd64 arm64 armhf; do
	dpkg-deb --fsys-tarfile "$OUT/uptight-agent_${DEBVER}_$a.deb" | tar -xO ./usr/bin/uptight-agent |
		cmp -s - "$ART/uptight-agent-$VERSION-linux-$(goarch "$a")" || die "uptight-agent_${DEBVER}_$a.deb does not hold its agent"
done
# Every package needs the keyring this release ships (or a later one), so
# apt keeps a host's copy of the repository key current.
[ "$(dpkg-deb -f "$OUT"/uptight-archive-keyring_*_all.deb Version)" = "$KEYRING_VERSION" ] ||
	die "the keyring package is not version $KEYRING_VERSION"
for d in "$OUT"/uptight_*.deb "$OUT"/uptight-agent_*.deb "$OUT"/uptight-web_*.deb; do
	dep=$(dpkg-deb -f "$d" Depends | tr ',' '\n' | sed -n 's/^ *uptight-archive-keyring (>= \(.*\))$/\1/p')
	[ -n "$dep" ] || die "$(basename "$d") does not depend on uptight-archive-keyring"
	dpkg --compare-versions "$KEYRING_VERSION" ge "$dep" ||
		die "$(basename "$d") needs uptight-archive-keyring >= $dep, but dist/keyring is $KEYRING_VERSION"
done

give_back "$OUT"
ls -1 "$OUT"/*.deb
